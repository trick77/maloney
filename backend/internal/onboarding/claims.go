package onboarding

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
)

// HasAdmin proves the caller's token has project admin on the target by
// listing its webhooks, which needs admin there.
//
// It is not a boolean: only 401 and 403 are a plain "no". Any other status
// (404 included) and any transport failure come back as *UpstreamError,
// because that is the forge's fault and not the caller's. The caller aborts
// the whole request on one, never one target; only RemoveAndUnclaim looks
// further into a 404 (goneForBot).
func HasAdmin(ctx context.Context, admin AdminClient, target Target) (bool, error) {
	if _, err := admin.Hooks(ctx, target.Project, target.Repo); err != nil {
		s := forge.Status(err)
		if s == http.StatusUnauthorized || s == http.StatusForbidden {
			return false, nil
		}
		return false, &UpstreamError{Target: target.Key(), Status: s, Err: err}
	}
	return true, nil
}

// Request is what the two orchestrators below work with.
type Request struct {
	Admin  AdminClient
	Bot    BotClient
	Claims ClaimStore
	// Team is the team as teams.yaml resolves it, never mutated; its claims
	// are read from Claims.
	Team *config.Team
	// Others are the other enabled teams: what their teams.yaml blocks hold
	// on the same server cannot be claimed. Their claims are the
	// store's to refuse.
	Others     []*config.Team
	WebhookURL string
	// Caller is recorded as the claim's author.
	Caller string
	Opts   Options
	// Log is written with the request's ctx, which carries team= (bound by
	// the caller with logging.With); nil discards.
	Log *slog.Logger
}

func (r *Request) log() *slog.Logger {
	if r.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.Log
}

// Effective is team as it holds targets right now: its teams.yaml projects
// united with its claims on its current server. A copy; team is not mutated.
func Effective(ctx context.Context, st ClaimStore, team *config.Team) (*config.Team, error) {
	claims, err := st.ClaimsOn(ctx, team.Slug, team.Forge.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("list claims: %w", err)
	}
	view := *team
	view.Projects = Union(team.Projects, claims)
	return &view, nil
}

// ClaimResult is what ClaimAndOnboard did.
type ClaimResult struct {
	Results []TargetResult
	Text    string
	Healthy bool
	// Claimed are the targets AddClaims wrote, never nil.
	Claimed []string
}

// ClaimAndOnboard takes `projects` with onboard/grant-bot: refuse what
// another team's teams.yaml holds, prove admin per target, claim what is
// proven (all or nothing against other teams' claims), then hook exactly
// those. A proven target the team's own teams.yaml covers is hooked but not
// claimed; its row says so.
//
// The hook step runs against a local view of the team: teams.yaml, its
// claims and the proven scopes, so the ownership check passes for what was
// (or, on a dry run, would have been) claimed.
//
// A *ClaimConflict comes back unwrapped, for the HTTP layer's 409. An
// *UpstreamError from the admin proof aborts everything, a *ProjectTarget
// comes before the forge or the store is asked.
func ClaimAndOnboard(ctx context.Context, req Request, scopes []config.ProjectScope) (*ClaimResult, error) {
	log := req.log()
	if err := refuseProjects(req.Team, scopes); err != nil {
		return nil, err
	}
	for _, scope := range scopes {
		if c := yamlHolder(req.Others, req.Team.Forge.BaseURL, scope); c != nil {
			return nil, c
		}
	}
	claims, err := req.Claims.ClaimsOn(ctx, req.Team.Slug, req.Team.Forge.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("list claims: %w", err)
	}

	var proven []config.ProjectScope
	var unproven []TargetResult
	for _, scope := range scopes {
		one := *req.Team
		one.Projects = []config.ProjectScope{scope}
		targets, err := TargetsFor(&one, nil)
		if err != nil {
			return nil, err
		}
		var okRepos []string
		for _, target := range targets {
			ok, err := HasAdmin(ctx, req.Admin, target)
			if err != nil {
				return nil, err
			}
			switch {
			case !ok:
				unproven = append(unproven, failed(target, fmt.Sprintf(
					"no project admin on %s with this token; not claimed", target.Key())))
			case target.Repo == "":
				proven = append(proven, scope)
			default:
				okRepos = append(okRepos, target.Repo)
			}
		}
		if len(okRepos) > 0 {
			proven = append(proven, config.ProjectScope{Key: scope.Key, Repos: okRepos})
		}
	}

	// What the team's own teams.yaml block covers already is onboarded but
	// never claimed: a claim row there would count as naming the repo
	// explicitly (exempt from exclude_repos), and remove could not tell it
	// from what teams.yaml holds.
	toClaim, yamlHeld := splitYAMLHeld(req.Team, proven)
	out := &ClaimResult{Claimed: []string{}}
	if len(toClaim) > 0 && !req.Opts.DryRun {
		claimed, err := req.Claims.AddClaims(ctx, req.Team.Slug, req.Team.Forge.BaseURL, toClaim, req.Caller)
		if err != nil {
			return nil, err
		}
		if claimed != nil {
			out.Claimed = claimed
		}
	}
	// view is what the hook step sees as the team's holdings. The proven
	// scopes count on a dry run too, so the ownership check passes.
	view := *req.Team
	view.Projects = Union(req.Team.Projects, claims, proven)

	var targets []Target
	if len(proven) > 0 {
		scoped := view
		scoped.Projects = proven
		if targets, err = TargetsFor(&scoped, nil); err != nil {
			return nil, err
		}
	}
	log.InfoContext(ctx, "onboard", "by", req.Caller, "action", string(actionFor(req.Opts)),
		"claimed", strings.Join(out.Claimed, ","), "targets", len(targets), "dry_run", req.Opts.DryRun)

	var rows []TargetResult
	if len(targets) > 0 {
		o := New(req.Admin, req.Bot, &view, req.WebhookURL, req.Opts, log)
		_, rows, _, _ = Run(ctx, o, actionFor(req.Opts), targets)
	}
	for i := range rows {
		if yamlHeld[strings.ToLower(rows[i].Target.Key())] {
			rows[i].Detail += "; held through teams.yaml, no claim stored"
		}
	}
	// The unprovable targets come first.
	out.Results = append(unproven, rows...)
	if out.Results == nil {
		out.Results = []TargetResult{}
	}
	out.Text = RenderResults(out.Results)
	out.Healthy = ResultsHealthy(out.Results)
	return out, nil
}

// splitYAMLHeld splits proven scopes into what is to be claimed and what
// the team's teams.yaml block covers already: a project it lists whole, or a
// repo it lists or whose project it lists whole (the hook step skips that
// one: the project hook covers it). yamlHeld are the latter's target keys,
// lower-case.
func splitYAMLHeld(team *config.Team, proven []config.ProjectScope) (toClaim []config.ProjectScope, yamlHeld map[string]bool) {
	yamlHeld = map[string]bool{}
	for _, s := range proven {
		if s.Repos == nil {
			if claimKind(team, s.Key) == "whole" {
				yamlHeld[strings.ToLower(s.Key)] = true
				continue
			}
			toClaim = append(toClaim, s)
			continue
		}
		var repos []string
		for _, r := range s.Repos {
			if owns(team, s.Key, r) {
				yamlHeld[strings.ToLower(s.Key+"/"+r)] = true
				continue
			}
			repos = append(repos, r)
		}
		if len(repos) > 0 {
			toClaim = append(toClaim, config.ProjectScope{Key: s.Key, Repos: repos})
		}
	}
	return toClaim, yamlHeld
}

func actionFor(opts Options) Action {
	if opts.GrantBot {
		return ActionGrantBot
	}
	return ActionOnboard
}

// yamlHolder is the conflict when another team's teams.yaml block holds any
// of scope on the same server, nil when none does. Project keys and repo
// slugs compare case-insensitively, as the forge's do.
func yamlHolder(others []*config.Team, server string, scope config.ProjectScope) *ClaimConflict {
	for _, other := range others {
		if other.Forge.BaseURL != server {
			continue
		}
		for _, held := range other.Projects {
			if !strings.EqualFold(held.Key, scope.Key) {
				continue
			}
			switch {
			case scope.Repos == nil:
				return &ClaimConflict{Project: scope.Key, OtherTeam: other.Slug}
			case held.Repos == nil:
				return &ClaimConflict{Project: scope.Key, Repo: scope.Repos[0], OtherTeam: other.Slug}
			}
			for _, r := range scope.Repos {
				if config.HasRepo(held.Repos, r) {
					return &ClaimConflict{Project: scope.Key, Repo: r, OtherTeam: other.Slug}
				}
			}
		}
	}
	return nil
}

// StoredClaim is one stored claim as the boot check reads it: the team, the
// server it was claimed on, the project and the repo ("" = whole project).
type StoredClaim struct {
	Team    string
	Server  string
	Project string
	Repo    string
}

// ClaimOverlap is a stored claim that another team's teams.yaml block holds
// on the claim's server: both teams would scan it.
type ClaimOverlap struct {
	Claim     StoredClaim
	OtherTeam string
}

func (o ClaimOverlap) String() string {
	return fmt.Sprintf("team %s claims %s on %s, held by team %s in teams.yaml",
		o.Claim.Team, Target{Project: o.Claim.Project, Repo: o.Claim.Repo}.Key(), o.Claim.Server, o.OtherTeam)
}

// YAMLOverlaps lists, in claims' order, every claim that another team's
// teams.yaml block holds on the server the claim was made on. A claim counts
// only on that server (ClaimsOn): one left behind when the team's forge
// url changed is inert and overlaps nothing on the new server. A
// claim is refused when made against teams.yaml; an overlap here means
// teams.yaml changed afterwards. teams are the enabled teams.
func YAMLOverlaps(claims []StoredClaim, teams []*config.Team) []ClaimOverlap {
	var out []ClaimOverlap
	for _, c := range claims {
		var others []*config.Team
		for _, t := range teams {
			if t.Slug != c.Team {
				others = append(others, t)
			}
		}
		scope := config.ProjectScope{Key: c.Project}
		if c.Repo != "" {
			scope.Repos = []string{c.Repo}
		}
		if hit := yamlHolder(others, c.Server, scope); hit != nil {
			out = append(out, ClaimOverlap{Claim: c, OtherTeam: hit.OtherTeam})
		}
	}
	return out
}

// InertClaims counts, per enabled team, its stored claims made on a server
// other than its current forge url, by that server: they count nowhere
// until the url points there again. Teams without any are left out.
func InertClaims(claims []StoredClaim, teams []*config.Team) map[string]map[string]int {
	current := map[string]string{}
	for _, t := range teams {
		current[t.Slug] = t.Forge.BaseURL
	}
	out := map[string]map[string]int{}
	for _, c := range claims {
		srv, ok := current[c.Team]
		if !ok || srv == c.Server {
			continue
		}
		if out[c.Team] == nil {
			out[c.Team] = map[string]int{}
		}
		out[c.Team][c.Server]++
	}
	return out
}

// RemoveResult is what RemoveAndUnclaim did.
type RemoveResult struct {
	Results     []TargetResult
	Text        string
	Healthy     bool
	Unclaimed   []string
	PurgedScans int
}

// RemoveAndUnclaim takes `projects` with remove: hooks off, claims gone, the
// team's scan data on those targets purged. A dry run counts only.
//
// Only claims can be given up: a target the team holds through teams.yaml is
// the maloney admin's to drop, and is refused with *NoClaim before anything
// is touched. A claim teams.yaml covers in full is dropped as a row only,
// hook and data kept. A whole-project scope means every claim the team has
// on that project, whether it holds the project or some of its repos.
// Giving a target up needs the same proof as taking it: admin on it. A
// target deleted on the forge (404 on the proof, and to the bot) is given up
// without: its claim and data go, there is no hook left to remove.
func RemoveAndUnclaim(ctx context.Context, req Request, scopes []config.ProjectScope) (*RemoveResult, error) {
	log := req.log()
	if err := refuseProjects(req.Team, scopes); err != nil {
		return nil, err
	}
	claims, err := req.Claims.ClaimsOn(ctx, req.Team.Slug, req.Team.Forge.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("list claims: %w", err)
	}
	claimed := *req.Team
	claimed.Projects = claims
	all, err := TargetsFor(&claimed, nil)
	if err != nil {
		return nil, err
	}

	var wanted []Target
	for _, scope := range scopes {
		if scope.Repos == nil {
			var mine []Target
			for _, t := range all {
				if strings.EqualFold(t.Project, scope.Key) {
					mine = append(mine, t)
				}
			}
			if len(mine) == 0 {
				if claimKind(req.Team, scope.Key) != "none" {
					return nil, yamlHeld(scope.Key)
				}
				return nil, &NoClaim{Msg: "no claim on " + scope.Key}
			}
			wanted = append(wanted, mine...)
			continue
		}
		keys := make([]string, 0, len(scope.Repos))
		for _, r := range scope.Repos {
			if owns(req.Team, scope.Key, r) && !owns(&claimed, scope.Key, r) {
				return nil, yamlHeld(scope.Key + "/" + r)
			}
			keys = append(keys, scope.Key+"/"+r)
		}
		some, err := TargetsFor(&claimed, keys)
		if err != nil {
			return nil, err
		}
		wanted = append(wanted, some...)
	}
	// A claim that teams.yaml covers in full (shadowed) is only a stored row:
	// dropping it leaves the hook and the scan data, which teams.yaml still
	// relies on, and needs no admin proof since the forge is not touched. A
	// claim teams.yaml covers in part (a whole-project claim over repos it
	// lists) is refused: its project hook and project-wide purge would take
	// those repos along.
	var shadowed, giveUp []Target
	for _, t := range wanted {
		switch {
		case shadowedByYAML(req.Team, t):
			shadowed = append(shadowed, t)
		case heldByYAML(req.Team, t):
			return nil, yamlHeld(t.Key())
		default:
			giveUp = append(giveUp, t)
		}
	}

	// A 404 from the admin proof that the bot gets too is the target deleted
	// on the forge: the claim (and with it the target, for every other team)
	// could otherwise never be given up. The caller is the team, by its
	// secret; the target is its own claim. Only here: claiming keeps failing
	// on a 404.
	var proven, gone []Target
	results := []TargetResult{}
	for _, target := range giveUp {
		ok, err := HasAdmin(ctx, req.Admin, target)
		var ue *UpstreamError
		if errors.As(err, &ue) && ue.Status == http.StatusNotFound {
			var isGone bool
			if isGone, err = goneForBot(ctx, req.Bot, target); isGone {
				gone = append(gone, target)
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		if ok {
			proven = append(proven, target)
		} else {
			results = append(results, failed(target, fmt.Sprintf(
				"no project admin on %s with this token; not removed", target.Key())))
		}
	}

	// The remove Onboarder takes the defaults for everything but the name and
	// the dry run: grant and prune never apply to a removal.
	view := *req.Team
	view.Projects = Union(req.Team.Projects, claims)
	o := New(req.Admin, req.Bot, &view, req.WebhookURL,
		Options{WebhookName: req.Opts.WebhookName, DryRun: req.Opts.DryRun}, log)
	var hookResults []TargetResult
	if len(proven) > 0 {
		_, hookResults, _, _ = Run(ctx, o, ActionRemove, proven)
	}
	// A target gone from the forge took its webhook along: no hook step,
	// only the claim and the data go.
	for _, t := range gone {
		detail := fmt.Sprintf("%s no longer exists on the forge (HTTP 404); its webhook went with it; claim dropped", t.Key())
		if req.Opts.DryRun {
			detail = fmt.Sprintf("dry-run: %s no longer exists on the forge (HTTP 404); would drop the claim", t.Key())
		}
		hookResults = append(hookResults, TargetResult{Target: t, Status: "ok", Detail: detail, Diff: []string{}})
	}

	out := &RemoveResult{Unclaimed: []string{}}
	// Purging runs for every hook result, the failed ones included: the claim
	// is given up either way, so the data goes with it. The claims are
	// dropped and the data purged in one transaction, the drop first: the
	// runner never finds a purged target still held.
	purge := make([]Target, len(hookResults))
	for i := range hookResults {
		purge[i] = hookResults[i].Target
	}
	counts := make([]int, len(purge))
	if req.Opts.DryRun {
		for i, t := range purge {
			if counts[i], err = req.Claims.CountScans(ctx, req.Team.Slug, t.Project, t.Repo); err != nil {
				return nil, err
			}
		}
	} else if len(purge)+len(shadowed) > 0 {
		drop := make([]config.ProjectScope, 0, len(purge)+len(shadowed))
		for _, t := range append(slices.Clone(purge), shadowed...) {
			drop = append(drop, scopeOf(t))
		}
		unclaimed, purged, err := req.Claims.Unclaim(ctx, req.Team.Slug, req.Team.Forge.BaseURL, drop, purge)
		if err != nil {
			return nil, err
		}
		if unclaimed != nil {
			out.Unclaimed = unclaimed
		}
		copy(counts, purged)
	}
	for i, n := range counts {
		if req.Opts.DryRun {
			hookResults[i].Detail += fmt.Sprintf("; dry-run: would purge %d scan(s)", n)
		} else {
			hookResults[i].Detail += fmt.Sprintf("; purged %d scan(s)", n)
		}
		out.PurgedScans += n
	}
	results = append(results, hookResults...)
	for _, t := range shadowed {
		detail := "claim dropped; still held through teams.yaml, webhook and scan data kept"
		if req.Opts.DryRun {
			detail = "dry-run: would drop the claim; still held through teams.yaml, webhook and scan data kept"
		}
		results = append(results, TargetResult{Target: t, Status: "ok", Detail: detail, Diff: []string{}})
	}
	log.InfoContext(ctx, "onboard", "by", req.Caller, "action", string(ActionRemove),
		"unclaimed", strings.Join(out.Unclaimed, ","), "purged_scans", out.PurgedScans, "dry_run", req.Opts.DryRun)

	out.Results = results
	out.Text = RenderResults(results)
	out.Healthy = ResultsHealthy(results)
	return out, nil
}

// goneForBot reports whether the bot gets a 404 on target as well. A forge
// may answer the caller 404 for a private repo its token cannot see, so the
// caller's 404 alone proves nothing. Any other failure is an *UpstreamError.
func goneForBot(ctx context.Context, bot BotClient, target Target) (bool, error) {
	err := reach(ctx, bot, target)
	switch s := forge.Status(err); {
	case err == nil:
		return false, nil
	case s == http.StatusNotFound:
		return true, nil
	default:
		return false, &UpstreamError{Target: target.Key(), Status: s, Err: err}
	}
}

// shadowedByYAML reports whether the team's teams.yaml block holds all of
// the target: the project whole, or the repo by name or by its project.
func shadowedByYAML(team *config.Team, t Target) bool {
	if t.IsProject() {
		return claimKind(team, t.Project) == "whole"
	}
	return owns(team, t.Project, t.Repo)
}

// heldByYAML reports whether the team's teams.yaml block holds any of the
// target: dropping the claim would then take a hook or scan data teams.yaml
// still relies on. For a project target any repo listed there counts, since
// the project hook and the project-wide purge cover it too.
func heldByYAML(team *config.Team, t Target) bool {
	if t.IsProject() {
		return claimKind(team, t.Project) != "none"
	}
	return owns(team, t.Project, t.Repo)
}

// scopeOf is the target as a claim scope.
func scopeOf(t Target) config.ProjectScope {
	if t.Repo == "" {
		return config.ProjectScope{Key: t.Project}
	}
	return config.ProjectScope{Key: t.Project, Repos: []string{t.Repo}}
}

func yamlHeld(key string) *NoClaim {
	return &NoClaim{Msg: key + " is held through teams.yaml; only the maloney admin can drop it"}
}
