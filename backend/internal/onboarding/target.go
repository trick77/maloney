// Package onboarding puts maloney's webhook on the forge's targets a team
// holds, grants the team's bot the write access a report PR needs, and takes
// both off again.
//
// A team holds what its teams.yaml block lists plus what it claimed through
// POST /onboard (ClaimStore), the union. A whole-project scope is one project
// webhook, a `repos:` list one repo webhook per slug. The caller can only
// narrow that set, never widen it, except by claiming. On a forge without
// project targets (config.Forge.WholeProjects) every target is a repo.
//
// Every write to a target goes through the team admin's own token
// (AdminClient); the bot's token (BotClient) only proves the bot can reach a
// target and accepts the access granted to it. The admin token lives in one client for the duration of the
// request and is never logged or stored.
//
// This package is the domain layer: no HTTP handlers, no status codes. The
// api package maps the error types in errors.go onto responses.
package onboarding

import (
	"fmt"
	"slices"
	"strings"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
)

// DefaultWebhookName is the name the hook is stored under, on a forge whose
// hooks have one.
const DefaultWebhookName = "maloney"

// WebhookPath prefixes a team's webhook route; the team slug follows it.
const WebhookPath = forge.WebhookPath

// WebhookURL is team's webhook URL on the instance reached at publicURL.
func WebhookURL(publicURL, team string) string {
	return strings.TrimSuffix(publicURL, "/") + WebhookPath + team
}

// Action selects what Run does with each target.
type Action string

const (
	// ActionStatus reports each target, writing nothing.
	ActionStatus Action = "status"
	// ActionOnboard creates or updates the webhooks.
	ActionOnboard Action = "onboard"
	// ActionGrantBot onboards and grants the bot write access where it has none.
	ActionGrantBot Action = "grant-bot"
	// ActionRemove removes the webhooks.
	ActionRemove Action = "remove"
)

// Target is a project (Repo == "": one project webhook) or a single repo.
type Target struct {
	Project string `json:"project"`
	Repo    string `json:"repo"`
}

// IsProject reports whether this is a whole-project target.
func (t Target) IsProject() bool { return t.Repo == "" }

// Key is the target as it is named in a request: `KEY` or `KEY/repo`.
func (t Target) Key() string {
	if t.Repo == "" {
		return t.Project
	}
	return t.Project + "/" + t.Repo
}

// Label is Key for a repo, and `KEY (project)` for a project, for the tables.
func (t Target) Label() string {
	if t.Repo == "" {
		return t.Project + " (project)"
	}
	return t.Key()
}

// BotPermission is the permission the bot needs on this target, in the words
// of a forge with project targets: it pushes a branch and opens the report
// PR.
func (t Target) BotPermission() string {
	if t.Repo == "" {
		return "PROJECT_WRITE"
	}
	return "REPO_WRITE"
}

// botPermission is what a message calls the access the bot needs on t.
func botPermission(team *config.Team, t Target) string {
	if !team.Forge.WholeProjects() {
		return "write"
	}
	return t.BotPermission()
}

// refuseProjects is a *ProjectTarget when a scope names a whole project on a
// forge that has no project targets.
func refuseProjects(team *config.Team, scopes []config.ProjectScope) error {
	if team.Forge.WholeProjects() {
		return nil
	}
	for _, s := range scopes {
		if s.Repos == nil {
			return &ProjectTarget{Project: s.Key}
		}
	}
	return nil
}

// Claim is how the team holds a target, and whether the bot can write to it.
type Claim struct {
	Owned bool
	// Kind is "whole", "repos" or "none": how the team holds the *project*.
	Kind string
	// BotCanWrite is what the report PR needs. Being able to READ the target
	// says nothing about that.
	BotCanWrite bool
}

// TargetResult is the outcome of one onboard/grant-bot/remove step.
//
// Detail is appended to after Run returns: RemoveAndUnclaim adds the purged
// scan count to every hook result, so these are handled by index, never by
// value copy.
type TargetResult struct {
	Target Target `json:"target"`
	// Status is "ok", "failed" or "skipped".
	Status string   `json:"status"`
	Detail string   `json:"detail"`
	Diff   []string `json:"diff"`
}

// StatusRow is one line of the status table.
type StatusRow struct {
	Target      Target `json:"target"`
	Owned       bool   `json:"owned"`
	BotCanWrite bool   `json:"bot_can_write"`
	// Webhook is "ok", "missing", "stale: …", "foreign: …", "HTTP <code>",
	// or why the target is not owned.
	Webhook string `json:"webhook"`
	// Stray are this instance's repo-level hooks under a project target.
	Stray []string `json:"stray"`
	// Foreign are same-named hooks pointing at another maloney instance.
	Foreign []string `json:"foreign"`
}

// TargetsFor returns the team's targets, optionally narrowed to subset
// (`KEY` or `KEY/repo`). A nil subset means all of them; an empty non-nil
// subset means none. A project target on a forge without them is a
// *ProjectTarget.
func TargetsFor(team *config.Team, subset []string) ([]Target, error) {
	if err := refuseProjects(team, team.Projects); err != nil {
		return nil, err
	}
	if !team.Forge.WholeProjects() {
		for _, s := range subset {
			if !strings.Contains(s, "/") {
				return nil, &ProjectTarget{Project: s}
			}
		}
	}
	var targets []Target
	for _, scope := range team.Projects {
		if scope.Repos == nil {
			targets = append(targets, Target{Project: scope.Key})
			continue
		}
		for _, repo := range scope.Repos {
			targets = append(targets, Target{Project: scope.Key, Repo: repo})
		}
	}
	if subset == nil {
		return targets, nil
	}
	// byKey is paired with known so the `known:` list keeps claim order; a
	// bare map would render it differently on every call. Keyed without case:
	// `pay/Ledger` asks for the target held as `PAY/ledger`.
	byKey := make(map[string]Target, len(targets))
	known := make([]string, 0, len(targets))
	for _, t := range targets {
		k := strings.ToLower(t.Key())
		if _, seen := byKey[k]; !seen {
			known = append(known, t.Key())
		}
		byKey[k] = t
	}
	var unknown []string
	for _, s := range subset {
		if _, ok := byKey[strings.ToLower(s)]; !ok {
			unknown = append(unknown, s)
		}
	}
	if len(unknown) > 0 {
		return nil, &UnknownTarget{Msg: fmt.Sprintf(
			"not held by team %s: %s; known: %s",
			team.Slug, strings.Join(unknown, ", "), strings.Join(known, ", "))}
	}
	out := make([]Target, 0, len(subset))
	for _, s := range subset {
		out = append(out, byKey[strings.ToLower(s)])
	}
	return out, nil
}

// Project keys and repo slugs compare case-insensitively everywhere below, as
// the forge's do: a claim on `plat` next to teams.yaml's `PLAT` is the same
// project, not a second target with a hook of its own.

// claimKind reports how the team holds the project: "whole", "repos" or
// "none". The scopes are merged (Union), so a key appears once.
func claimKind(team *config.Team, project string) string {
	for _, p := range team.Projects {
		if strings.EqualFold(p.Key, project) {
			if p.Repos == nil {
				return "whole"
			}
			return "repos"
		}
	}
	return "none"
}

// owns reports whether any of the team's scopes covers the repo.
func owns(team *config.Team, project, repo string) bool {
	for _, p := range team.Projects {
		if strings.EqualFold(p.Key, project) && (p.Repos == nil || config.HasRepo(p.Repos, repo)) {
			return true
		}
	}
	return false
}

// Union merges scope lists per project key, in first-seen order and
// spelling: a whole project absorbs any repo list on its key, repo lists are
// joined without duplicates. It is how a team's teams.yaml projects and its
// claims add up.
func Union(lists ...[]config.ProjectScope) []config.ProjectScope {
	var out []config.ProjectScope
	at := map[string]int{}
	for _, list := range lists {
		for _, s := range list {
			key := strings.ToUpper(s.Key)
			i, seen := at[key]
			switch {
			case !seen:
				at[key] = len(out)
				scope := config.ProjectScope{Key: s.Key}
				if s.Repos != nil {
					scope.Repos = slices.Clone(s.Repos)
				}
				out = append(out, scope)
			case out[i].Repos == nil:
				// Already the whole project.
			case s.Repos == nil:
				out[i].Repos = nil
			default:
				for _, r := range s.Repos {
					if !config.HasRepo(out[i].Repos, r) {
						out[i].Repos = append(out[i].Repos, r)
					}
				}
			}
		}
	}
	return out
}

// notOwnedReason explains why a target is not the team's to onboard.
func notOwnedReason(target Target, claim Claim) string {
	if target.IsProject() && claim.Kind == "repos" {
		return fmt.Sprintf(
			"this team holds specific repos of %s; onboard those, or claim the whole project", target.Project)
	}
	return "not held by this team; claim it first (projects in the body)"
}

// wholeClaimReason explains why a repo webhook is refused under a
// whole-project claim: the project hook already delivers every event.
func wholeClaimReason(target Target) string {
	return fmt.Sprintf(
		"this team holds all of %s: one project webhook "+
			"covers it, a repo webhook next to it would deliver every event twice", target.Project)
}
