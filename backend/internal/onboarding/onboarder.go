package onboarding

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/ship/kit/logging"
)

// repoHookConcurrency bounds the per-repo webhook listings in flight. One
// listing per repo and a project has dozens, so a few at a time keeps the
// request short without hammering Bitbucket.
const repoHookConcurrency = 4

// Options are the knobs the caller sets per request. The zero value is the
// default: name "maloney", no dry run, no bot grant, prune on (hence
// NoPrune, not Prune).
type Options struct {
	// WebhookName defaults to DefaultWebhookName when empty.
	WebhookName string
	DryRun      bool
	// GrantBot: grant the bot write access where it has none, instead of
	// skipping the target.
	GrantBot bool
	// NoPrune leaves stray repo-level hooks under a project target alone.
	NoPrune bool
}

// Onboarder holds one request's clients and settings.
type Onboarder struct {
	admin      AdminClient
	bot        BotClient
	team       *config.Team
	webhookURL string
	opts       Options
	log        *slog.Logger

	// instanceURL is webhookURL up to the last WebhookPath. Hooks are matched
	// by name AND instance: a hook named `maloney` that points at another
	// instance (intg next to prod) is reported, never pruned or rewritten.
	instanceURL string
}

// New builds an Onboarder for team, whose Projects are everything it holds
// (Union of teams.yaml and its claims). log may be nil. Every line is
// written with the ctx passed in, so team= comes from what the caller bound
// there (logging.With) or on log.
func New(admin AdminClient, bot BotClient, team *config.Team, webhookURL string, opts Options, log *slog.Logger) *Onboarder {
	if opts.WebhookName == "" {
		opts.WebhookName = DefaultWebhookName
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Onboarder{
		admin: admin, bot: bot, team: team, webhookURL: webhookURL,
		opts: opts, log: log, instanceURL: instanceURL(webhookURL),
	}
}

// instanceURL cuts a webhook URL at its LAST WebhookPath. Without the
// separator the URL is returned unchanged.
func instanceURL(webhookURL string) string {
	if i := strings.LastIndex(webhookURL, WebhookPath); i >= 0 {
		return webhookURL[:i]
	}
	return webhookURL
}

// -- claim and access -- //

// claim decides whether the team holds the target and, when it does, whether
// the bot can WRITE to it.
//
// Write, not read: the bot pushes a branch and opens the report PR, and
// grant-bot grants PROJECT_WRITE / REPO_WRITE for exactly that reason.
// Proving the bot can GET the repository proves nothing about that.
//
// Both checks run. Reaching the target at all is the bot's own token
// answering, and it separates "no access whatsoever" from "read-only"; the
// permission read needs admin rights, so it goes through the caller's token.
//
// Every error is swallowed: 401, 403, 404, 500, a timeout, DNS, TLS all mean
// "cannot write", and none of them is the caller's fault. The exact opposite
// of HasAdmin, which only forgives 401/403.
func (o *Onboarder) claim(ctx context.Context, target Target) Claim {
	kind := claimKind(o.team, target.Project)
	owned := kind == "whole"
	if target.Repo != "" {
		owned = owns(o.team, target.Project, target.Repo)
	}
	if !owned {
		return Claim{Owned: false, Kind: kind}
	}

	var err error
	if target.Repo == "" {
		err = o.bot.GetProject(ctx, target.Project)
	} else {
		_, err = o.bot.RepoInfo(ctx, target.Project, target.Repo)
	}
	if err != nil {
		o.log.InfoContext(ctx, "bot_unreachable", "target", target.Key(), logging.Err(err))
		return Claim{Owned: true, Kind: kind}
	}

	perm, err := o.admin.UserPermissionOn(ctx, target.Project, target.Repo, o.bot.BotUsername())
	if err != nil {
		o.log.InfoContext(ctx, "bot_permission_unreadable", "target", target.Key(), logging.Err(err))
		return Claim{Owned: true, Kind: kind}
	}
	if !perm.CanWrite() {
		o.log.InfoContext(ctx, "bot_cannot_write", "target", target.Key(),
			"permission", string(perm), "needs", target.BotPermission())
		return Claim{Owned: true, Kind: kind}
	}
	return Claim{Owned: true, Kind: kind, BotCanWrite: true}
}

// isOurs reports whether a hook belongs to this instance. The trailing slash
// is load-bearing: without it https://m.example.com.evil/webhooks/... matches
// https://m.example.com.
func (o *Onboarder) isOurs(hook map[string]any) bool {
	url, ok := hook["url"].(string)
	return ok && strings.HasPrefix(url, o.instanceURL+"/")
}

// hookNamed finds the first hook with that name.
func hookNamed(hooks []map[string]any, name string) map[string]any {
	for _, h := range hooks {
		if n, ok := h["name"].(string); ok && n == name {
			return h
		}
	}
	return nil
}

// hookID reads a JSON-decoded id, which arrives as a float64.
func hookID(hook map[string]any) (int, error) {
	switch v := hook["id"].(type) {
	case float64:
		return int(v), nil
	case int:
		return v, nil
	}
	return 0, fmt.Errorf("webhook has no numeric id: %v", hook["id"])
}

// hookURL is a hook's url for a message; a missing one renders as "None".
func hookURL(hook map[string]any) string {
	if u, ok := hook["url"].(string); ok {
		return u
	}
	return "None"
}

func (o *Onboarder) buildWebhookBody() bitbucket.Webhook {
	w := bitbucket.Webhook{
		Name:                    o.opts.WebhookName,
		URL:                     o.webhookURL,
		Active:                  true,
		Events:                  slices.Clone(WebhookEvents),
		SSLVerificationRequired: true,
	}
	w.Configuration.Secret = o.team.WebhookSecret
	return w
}

// quoted renders a string for the messages that carry one: single quotes,
// switching to double quotes when the value holds a single quote and no
// double, otherwise backslash-escaping the inner quote.
func quoted(s string) string {
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}

// quotedList renders a string slice as ['a', 'b'], each entry through quoted.
func quotedList(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = quoted(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// isTruthy reports whether a JSON-decoded value is non-empty: nil, false, "",
// 0 and an empty list or map are falsey, everything else truthy. A null must
// read the same as false in the active/ssl checks.
func isTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	}
	return true
}

// diffWebhook lists what an existing hook would have to change to match ours.
// The order is fixed and part of the user-facing text. An empty diff means
// the hook is up to date. ["create"] is a reserved sentinel, never produced
// here.
func (o *Onboarder) diffWebhook(existing map[string]any) []string {
	diffs := []string{}
	if u, ok := existing["url"].(string); !ok || u != o.webhookURL {
		var was string
		switch {
		case ok:
			was = quoted(u)
		case existing["url"] == nil:
			was = "None"
		default:
			was = fmt.Sprintf("%v", existing["url"])
		}
		diffs = append(diffs, fmt.Sprintf("url: %s -> %s", was, quoted(o.webhookURL)))
	}

	existingEvents := map[string]bool{}
	if evs, ok := existing["events"].([]any); ok {
		for _, e := range evs {
			if s, ok := e.(string); ok {
				existingEvents[s] = true
			}
		}
	}
	required := map[string]bool{}
	for _, e := range WebhookEvents {
		required[e] = true
	}
	var missing, extra []string
	for e := range required {
		if !existingEvents[e] {
			missing = append(missing, e)
		}
	}
	for e := range existingEvents {
		if !required[e] {
			extra = append(extra, e)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		sort.Strings(missing)
		sort.Strings(extra)
		diffs = append(diffs, fmt.Sprintf("events: missing=%s extra=%s", quotedList(missing), quotedList(extra)))
	}

	// Absent means true: Bitbucket omits neither, but a hand-made body might.
	if v, present := existing["active"]; present && !isTruthy(v) {
		diffs = append(diffs, "active: False -> True")
	}
	if v, present := existing["sslVerificationRequired"]; present && !isTruthy(v) {
		diffs = append(diffs, "sslVerificationRequired: False -> True")
	}
	// Bitbucket never returns the stored secret, so only its absence is
	// visible; a secret-only change needs remove + onboard.
	if !isTruthy(existing["configuration"]) {
		diffs = append(diffs, "configuration.secret: (unset) -> (set)")
	}
	return diffs
}

// -- building blocks -- //

// UpsertWebhook creates or updates the webhook on the target and returns its
// id with the diff that was applied. A fresh hook comes back as ["create"];
// on a dry run its id is -1.
func (o *Onboarder) UpsertWebhook(ctx context.Context, target Target) (int, []string, error) {
	hooks, err := o.admin.ListWebhooks(ctx, target.Project, target.Repo)
	if err != nil {
		return 0, nil, err
	}
	existing := hookNamed(hooks, o.opts.WebhookName)
	if existing != nil && !o.isOurs(existing) {
		return 0, nil, &ForeignHook{Msg: fmt.Sprintf(
			"%s hook points at another maloney instance (%s); "+
				"gone? remove it with that instance first, else use another name",
			quoted(o.opts.WebhookName), hookURL(existing))}
	}
	body := o.buildWebhookBody()
	if existing == nil {
		if o.opts.DryRun {
			return -1, []string{"create"}, nil
		}
		created, err := o.admin.CreateWebhook(ctx, target.Project, target.Repo, body)
		if err != nil {
			return 0, nil, err
		}
		o.log.InfoContext(ctx, "webhook_created", "target", target.Key(), "name", o.opts.WebhookName, "id", created.ID)
		return created.ID, []string{"create"}, nil
	}

	id, err := hookID(existing)
	if err != nil {
		return 0, nil, err
	}
	diff := o.diffWebhook(existing)
	if len(diff) == 0 || o.opts.DryRun {
		return id, diff, nil
	}
	if _, err := o.admin.UpdateWebhook(ctx, target.Project, target.Repo, id, body); err != nil {
		return 0, nil, err
	}
	o.log.InfoContext(ctx, "webhook_updated", "target", target.Key(), "id", id, "changes", strings.Join(diff, "; "))
	return id, diff, nil
}

// StrayHook is one of this instance's repo-level hooks under a project target.
type StrayHook struct {
	Target Target
	ID     int
}

// StrayRepoHooks lists this instance's repo-level hooks under a project, and
// the same-named foreign ones. With a project webhook in place the former
// deliver every event a second time; the latter belong to another instance
// and are left alone.
//
// Both lists come back in the order the repos were listed: a map would
// randomise the status table and the pruned list.
func (o *Onboarder) StrayRepoHooks(ctx context.Context, project string) ([]StrayHook, []string, error) {
	repos, err := o.admin.ListProjectRepos(ctx, project)
	if err != nil {
		return nil, nil, err
	}
	slugs := make([]string, 0, len(repos))
	for _, r := range repos {
		if r.Slug != "" {
			slugs = append(slugs, r.Slug)
		}
	}

	found := make([][]map[string]any, len(slugs))
	errs := make([]error, len(slugs))
	sem := make(chan struct{}, repoHookConcurrency)
	var wg sync.WaitGroup
	for i, slug := range slugs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			found[i], errs[i] = o.admin.ListWebhooks(ctx, project, slug)
		})
	}
	wg.Wait()

	// First error in LISTING order wins, not whichever goroutine failed
	// first: a scheduling-dependent error would make the message vary.
	for _, err := range errs {
		if err != nil {
			return nil, nil, err
		}
	}

	var stray []StrayHook
	var foreign []string
	for i, slug := range slugs {
		hook := hookNamed(found[i], o.opts.WebhookName)
		if hook == nil {
			continue
		}
		repoTarget := Target{Project: project, Repo: slug}
		if !o.isOurs(hook) {
			foreign = append(foreign, repoTarget.Key()+" -> "+hookURL(hook))
			continue
		}
		id, err := hookID(hook)
		if err != nil {
			return nil, nil, err
		}
		stray = append(stray, StrayHook{Target: repoTarget, ID: id})
	}
	return stray, foreign, nil
}

// PruneRepoHooks deletes this instance's stray repo-level hooks under a
// project, one at a time and not transactionally: a failure halfway leaves
// the earlier deletions done. Foreign hooks are only warned about.
func (o *Onboarder) PruneRepoHooks(ctx context.Context, project string) ([]string, error) {
	stray, foreign, err := o.StrayRepoHooks(ctx, project)
	if err != nil {
		return nil, err
	}
	for _, entry := range foreign {
		o.log.WarnContext(ctx, "foreign_repo_hook_left_alone", "hook", entry, "name", o.opts.WebhookName)
	}
	pruned := []string{}
	for _, s := range stray {
		if !o.opts.DryRun {
			if err := o.admin.DeleteWebhook(ctx, project, s.Target.Repo, s.ID); err != nil {
				return nil, err
			}
			o.log.InfoContext(ctx, "stray_repo_hook_deleted", "target", s.Target.Key(), "id", s.ID)
		}
		pruned = append(pruned, s.Target.Key())
	}
	return pruned, nil
}

// refuseRepoTarget returns why a repo target is refused, or "" when it is
// not. A repo hook is refused next to a project webhook of this instance:
// every event would then be delivered twice (see PruneRepoHooks).
//
// No project admin on a shared project (401/403) is not a refusal: there is
// nothing more to check. Any other failure is returned, because a Bitbucket
// hiccup is not a licence to double-hook.
func (o *Onboarder) refuseRepoTarget(ctx context.Context, target Target, claim Claim) (string, error) {
	if target.IsProject() {
		return "", nil
	}
	if claim.Kind == "whole" {
		return wholeClaimReason(target), nil
	}
	hooks, err := o.admin.ListWebhooks(ctx, target.Project, "")
	if err != nil {
		if s := forge.Status(err); s == http.StatusUnauthorized || s == http.StatusForbidden {
			return "", nil
		}
		return "", err
	}
	projectHook := hookNamed(hooks, o.opts.WebhookName)
	if projectHook != nil && o.isOurs(projectHook) {
		id := "None"
		if n, err := hookID(projectHook); err == nil {
			id = fmt.Sprintf("%d", n)
		}
		return fmt.Sprintf(
			"%s still has this instance's project webhook (id=%s), "+
				"which delivers every event as well; remove it first", target.Project, id), nil
	}
	return "", nil
}
