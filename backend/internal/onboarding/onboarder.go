package onboarding

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/ship/kit/logging"
)

// repoHookConcurrency bounds the per-repo webhook listings in flight. One
// listing per repo and a project has dozens, so a few at a time keeps the
// request short without hammering the forge.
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
	// Hooks without a name are matched by instance alone.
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
// grant-bot grants write access for exactly that reason.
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

	if err := reach(ctx, o.bot, target); err != nil {
		o.log.InfoContext(ctx, "bot_unreachable", "target", target.Key(), logging.Err(err))
		return Claim{Owned: true, Kind: kind}
	}

	access, err := o.admin.Access(ctx, target.Project, target.Repo, o.bot.BotUsername())
	if err != nil {
		o.log.InfoContext(ctx, "bot_permission_unreadable", "target", target.Key(), logging.Err(err))
		return Claim{Owned: true, Kind: kind}
	}
	if !access.CanWrite {
		o.log.InfoContext(ctx, "bot_cannot_write", "target", target.Key(),
			"permission", access.Label, "needs", botPermission(o.team, target))
		return Claim{Owned: true, Kind: kind}
	}
	return Claim{Owned: true, Kind: kind, BotCanWrite: true}
}

// reach reads the target on the bot's own token, nil when the bot can see it.
func reach(ctx context.Context, bot BotClient, target Target) error {
	if target.Repo == "" {
		return bot.GetProject(ctx, target.Project)
	}
	_, err := bot.RepoInfo(ctx, target.Project, target.Repo)
	return err
}

// isOurs reports whether a hook belongs to this instance. The trailing slash
// is load-bearing: without it https://m.example.com.evil/webhooks/... matches
// https://m.example.com. A hook without a name has only its URL to tell it
// from anything else on this host, so that one must be a webhook route.
func (o *Onboarder) isOurs(hook *forge.Hook) bool {
	prefix := o.instanceURL + "/"
	if hook.Name == "" {
		prefix = o.instanceURL + WebhookPath
	}
	return strings.HasPrefix(hook.URL, prefix)
}

// findHook is the first hook with the wanted name, whichever instance it
// belongs to. Without one it is a nameless hook of this instance, the one at
// the team's own URL first; other nameless hooks are nobody's business here.
func (o *Onboarder) findHook(hooks []forge.Hook) *forge.Hook {
	var nameless *forge.Hook
	for i := range hooks {
		h := &hooks[i]
		switch {
		case h.Name == o.opts.WebhookName:
			return h
		case h.Name != "" || !o.isOurs(h):
		case nameless == nil || (h.URL == o.webhookURL && nameless.URL != o.webhookURL):
			nameless = h
		}
	}
	return nameless
}

// hookID is the hook's id, an error when the forge sent none that is a
// number.
func hookID(hook *forge.Hook) (int, error) {
	if hook.ID == 0 {
		return 0, fmt.Errorf("webhook has no numeric id: %v", hook.Raw["id"])
	}
	return hook.ID, nil
}

// hookURL is a hook's url for a message; a missing one renders as "None".
func hookURL(hook *forge.Hook) string {
	if hook.URL == "" {
		return "None"
	}
	return hook.URL
}

// hookSpec is the webhook the team should have.
func (o *Onboarder) hookSpec() forge.HookSpec {
	return forge.HookSpec{Name: o.opts.WebhookName, URL: o.webhookURL, Secret: o.team.WebhookSecret}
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

// drift is what the hook would have to change to match hookSpec, never nil.
// Empty means it is up to date.
func (o *Onboarder) drift(hook *forge.Hook) []string {
	return append([]string{}, o.admin.HookDrift(*hook, o.hookSpec())...)
}

// -- building blocks -- //

// UpsertWebhook creates or updates the webhook on the target and returns its
// id with the diff that was applied. A fresh hook comes back as ["create"];
// on a dry run its id is -1.
func (o *Onboarder) UpsertWebhook(ctx context.Context, target Target) (int, []string, error) {
	hooks, err := o.admin.Hooks(ctx, target.Project, target.Repo)
	if err != nil {
		return 0, nil, err
	}
	existing := o.findHook(hooks)
	if existing != nil && !o.isOurs(existing) {
		return 0, nil, &ForeignHook{Msg: fmt.Sprintf(
			"%s hook points at another maloney instance (%s); "+
				"gone? remove it with that instance first, else use another name",
			quoted(o.opts.WebhookName), hookURL(existing))}
	}
	if existing == nil {
		if o.opts.DryRun {
			return -1, []string{"create"}, nil
		}
		id, err := o.admin.CreateHook(ctx, target.Project, target.Repo, o.hookSpec())
		if err != nil {
			return 0, nil, err
		}
		o.log.InfoContext(ctx, "webhook_created", "target", target.Key(), "name", o.opts.WebhookName, "id", id)
		return id, []string{"create"}, nil
	}

	id, err := hookID(existing)
	if err != nil {
		return 0, nil, err
	}
	diff := o.drift(existing)
	if len(diff) == 0 || o.opts.DryRun {
		return id, diff, nil
	}
	if err := o.admin.UpdateHook(ctx, target.Project, target.Repo, id, o.hookSpec()); err != nil {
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
// randomise the status table and the pruned list. A forge without a project
// listing has no project targets, so no stray hooks either.
func (o *Onboarder) StrayRepoHooks(ctx context.Context, project string) ([]StrayHook, []string, error) {
	repos, err := o.admin.ListProjectRepos(ctx, project)
	if errors.Is(err, forge.ErrUnsupported) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	slugs := make([]string, 0, len(repos))
	for _, r := range repos {
		if r.Slug != "" {
			slugs = append(slugs, r.Slug)
		}
	}

	found := make([][]forge.Hook, len(slugs))
	errs := make([]error, len(slugs))
	sem := make(chan struct{}, repoHookConcurrency)
	var wg sync.WaitGroup
	for i, slug := range slugs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			found[i], errs[i] = o.admin.Hooks(ctx, project, slug)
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
		hook := o.findHook(found[i])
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
			if err := o.admin.DeleteHook(ctx, project, s.Target.Repo, s.ID); err != nil {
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
// every event would then be delivered twice (see PruneRepoHooks). A forge
// without project targets has no such hook to ask for.
//
// No project admin on a shared project (401/403) is not a refusal: there is
// nothing more to check. Any other failure is returned, because a hiccup of
// the forge is not a licence to double-hook.
func (o *Onboarder) refuseRepoTarget(ctx context.Context, target Target, claim Claim) (string, error) {
	if target.IsProject() || !o.team.Forge.WholeProjects() {
		return "", nil
	}
	if claim.Kind == "whole" {
		return wholeClaimReason(target), nil
	}
	hooks, err := o.admin.Hooks(ctx, target.Project, "")
	if err != nil {
		if s := forge.Status(err); s == http.StatusUnauthorized || s == http.StatusForbidden {
			return "", nil
		}
		return "", err
	}
	projectHook := o.findHook(hooks)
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
