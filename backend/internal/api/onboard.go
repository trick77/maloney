// Package api is the team-facing HTTP surface: onboarding a team's Bitbucket
// projects onto this instance.
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/secret"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/onboarding"
)

// OnboardRoute is the pattern Onboard is mounted under.
const OnboardRoute = "POST /onboard/{team}"

// maxBodyBytes bounds the request body. Behind auth, so only a backstop, but
// an authenticated caller is still no reason to read without a bound.
const maxBodyBytes = 1 << 20

// Bitbucket is a team's client on its bot account as onboarding uses it: the
// bot's reachability proof, and a copy on the caller's own token for the
// admin calls.
type Bitbucket interface {
	onboarding.BotClient
	WithToken(token string) onboarding.AdminClient
}

// BitbucketFactory builds the client for team's bot account.
type BitbucketFactory func(team *config.Team) (Bitbucket, error)

// BitbucketClients is the production factory: bitbucket.New on the team's
// account, logging through log. One client per team, built on first use and
// kept: each holds its own transport and connection pool, which a client per
// request would leak. The teams are fixed for the process's life.
func BitbucketClients(log *slog.Logger) BitbucketFactory {
	var mu sync.Mutex
	clients := map[string]Bitbucket{}
	return func(team *config.Team) (Bitbucket, error) {
		mu.Lock()
		defer mu.Unlock()
		if c, ok := clients[team.Slug]; ok {
			return c, nil
		}
		c, err := bitbucket.New(team.Slug, team.Bitbucket, log)
		if err != nil {
			return nil, err
		}
		clients[team.Slug] = Wrap(c)
		return clients[team.Slug], nil
	}
}

// Wrap is c as onboarding's Bitbucket, for a caller that keeps its own
// client per team and shares it with the other packages.
func Wrap(c *bitbucket.Client) Bitbucket { return bitbucketClient{c} }

// bitbucketClient adapts *bitbucket.Client, whose WithToken returns its own
// concrete type, to Bitbucket.
type bitbucketClient struct{ *bitbucket.Client }

func (c bitbucketClient) WithToken(token string) onboarding.AdminClient {
	return c.Client.WithToken(token)
}

// OnboardDeps is what Onboard needs.
type OnboardDeps struct {
	// Teams are the enabled teams, Disabled the rest by slug with the reason
	// (config.Config's two fields).
	Teams    []*config.Team
	Disabled map[string]string
	// Holders are the teams whose teams.yaml projects no other team can
	// claim: every team the boot check (app's checkClaims) reads, so those
	// whose model client could not be built too, and what the blocks that
	// failed validation still hold (config.Config.Held). nil is Teams. A
	// team here but not in Teams is never served itself.
	Holders []*config.Team
	// PublicURL is how Bitbucket reaches this instance; "" answers 503.
	PublicURL string
	Bitbucket BitbucketFactory
	Claims    onboarding.ClaimStore
	Log       *slog.Logger
}

// onboardRequest is the body. Decoded strictly: an unknown field is refused
// rather than ignored, so an operator typo is not silently dropped.
type onboardRequest struct {
	Action   *string             `json:"action"`
	Projects *[]projectScopeView `json:"projects"`
	Targets  *[]string           `json:"targets"`
	DryRun   *bool               `json:"dry_run"`
	Name     *string             `json:"name"`
	Prune    *bool               `json:"prune"`
}

// projectScopeView is a teams.yaml `projects:` entry on the wire.
type projectScopeView struct {
	Key   string   `json:"key"`
	Repos []string `json:"repos,omitempty"`
}

// onboardResponse is the answer. The pointers are the keys only some
// actions send.
type onboardResponse struct {
	Action      string    `json:"action"`
	Claimed     *[]string `json:"claimed,omitempty"`
	Healthy     bool      `json:"healthy"`
	PurgedScans *int      `json:"purged_scans,omitempty"`
	Rows        any       `json:"rows"` // []StatusRow for status, else []TargetResult
	Team        string    `json:"team"`
	Text        string    `json:"text"`
	Unclaimed   *[]string `json:"unclaimed,omitempty"`
	WebhookURL  string    `json:"webhook_url"`
}

func (b *onboardResponse) fill(results []onboarding.TargetResult, text string, healthy bool) {
	b.Rows, b.Text, b.Healthy = results, text, healthy
}

// conflictBody is the 409: the canonical {"error"} plus who holds the target.
type conflictBody struct {
	Error    string         `json:"error"`
	Conflict conflictHolder `json:"conflict"`
}

type conflictHolder struct {
	Target string `json:"target"`
	Team   string `json:"team"`
}

var validActions = map[string]bool{"status": true, "onboard": true, "grant-bot": true, "remove": true}

// Onboard is POST /onboard/{team}: put maloney's webhook on the team's
// projects and repos, grant its bot write access, and with `projects` in the
// body claim them first (or, with remove, give them up along with the
// team's scan data on them).
//
// Authenticated by the team's webhook secret as a bearer token. The
// Bitbucket calls run on the caller's own token (X-Bitbucket-Token), used
// for this request and dropped: a claim needs project admin on the target,
// proven with that token.
func Onboard(d OnboardDeps) http.Handler {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	return http.HandlerFunc(d.serve)
}

func (d OnboardDeps) serve(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("team")
	ctx := logging.With(r.Context(), "team", slug)
	r = r.WithContext(ctx)

	// 404 and 503 for the slug come before auth: "disabled" rather than
	// "unknown" is the difference between reading the startup log and
	// hunting a typo, and neither leaks a secret.
	team, others := d.lookup(slug)
	if team == nil {
		if reason, ok := d.Disabled[slug]; ok {
			d.Log.WarnContext(ctx, "onboard_rejected_team_disabled", "reason", reason)
			httpx.WriteError(w, http.StatusServiceUnavailable,
				"team "+slug+" is disabled, see the maloney startup log")
			return
		}
		httpx.WriteError(w, http.StatusNotFound, "unknown team")
		return
	}
	presented, ok := httpx.Bearer(r)
	if !ok {
		httpx.WriteError(w, http.StatusUnauthorized, "Authorization: Bearer <the team's webhook secret> required")
		return
	}
	if !secret.Match(presented, team.WebhookSecret) {
		httpx.WriteError(w, http.StatusUnauthorized, "wrong team secret")
		return
	}
	if d.PublicURL == "" {
		httpx.WriteError(w, http.StatusServiceUnavailable,
			config.EnvPublicFQDN+" is not set on this instance; onboarding is disabled")
		return
	}

	var body onboardRequest
	if !decodeStrict(w, r, &body) {
		return
	}
	action := "status"
	if body.Action != nil {
		action = *body.Action
	}
	if !validActions[action] {
		httpx.WriteError(w, http.StatusUnprocessableEntity, "action must be one of status, onboard, grant-bot, remove")
		return
	}
	if body.Projects != nil && action == "status" {
		httpx.WriteError(w, http.StatusBadRequest, "projects only with onboard, grant-bot or remove")
		return
	}
	if body.Projects != nil && body.Targets != nil {
		httpx.WriteError(w, http.StatusBadRequest, "projects and targets are exclusive")
		return
	}
	var scopes []config.ProjectScope
	if body.Projects != nil {
		var err error
		if scopes, err = scopesOf(*body.Projects); err != nil {
			code := http.StatusUnprocessableEntity
			var fe *formatError
			if errors.As(err, &fe) {
				code = http.StatusBadRequest
			}
			httpx.WriteError(w, code, err.Error())
			return
		}
	}

	// The caller's own Bitbucket token, for this request only. Never logged,
	// never stored: it proves itself per target.
	token := strings.TrimSpace(r.Header.Get("X-Bitbucket-Token"))
	if token == "" {
		httpx.WriteError(w, http.StatusUnauthorized,
			"X-Bitbucket-Token: <your Bitbucket HTTP access token with project admin> required")
		return
	}
	bot, err := d.Bitbucket(team)
	if err != nil {
		httpx.ServerError(w, r, fmt.Errorf("onboard: bitbucket client: %w", err), "Internal Server Error")
		return
	}

	opts := onboarding.Options{
		GrantBot: action == "grant-bot",
		DryRun:   body.DryRun != nil && *body.DryRun,
		NoPrune:  body.Prune != nil && !*body.Prune,
	}
	if body.Name != nil {
		opts.WebhookName = strings.TrimSpace(*body.Name)
	}
	webhookURL := onboarding.WebhookURL(d.PublicURL, slug)
	req := onboarding.Request{
		Admin: bot.WithToken(token), Bot: bot, Claims: d.Claims, Team: team, Others: others,
		WebhookURL: webhookURL, Caller: "team:" + slug, Opts: opts, Log: d.Log,
	}
	resp := onboardResponse{Team: slug, Action: action, WebhookURL: webhookURL}

	switch {
	case body.Projects != nil && action != "remove":
		res, err := onboarding.ClaimAndOnboard(ctx, req, scopes)
		if err != nil {
			writeError(w, r, err)
			return
		}
		resp.Claimed = &res.Claimed
		resp.fill(res.Results, res.Text, res.Healthy)

	case body.Projects != nil:
		res, err := onboarding.RemoveAndUnclaim(ctx, req, scopes)
		if err != nil {
			writeError(w, r, err)
			return
		}
		resp.Unclaimed, resp.PurgedScans = &res.Unclaimed, &res.PurgedScans
		resp.fill(res.Results, res.Text, res.Healthy)

	default:
		eff, err := onboarding.Effective(ctx, d.Claims, team)
		if err != nil {
			writeError(w, r, err)
			return
		}
		var subset []string
		if body.Targets != nil {
			subset = *body.Targets
		}
		targets, err := onboarding.TargetsFor(eff, subset)
		if err != nil {
			writeError(w, r, err)
			return
		}
		if len(targets) == 0 {
			httpx.WriteError(w, http.StatusBadRequest, "no targets: claim a project first (projects in the body)")
			return
		}
		o := onboarding.New(req.Admin, bot, eff, webhookURL, opts, d.Log)
		rows, results, text, healthy := onboarding.Run(ctx, o, onboarding.Action(action), targets)
		resp.fill(results, text, healthy)
		if rows != nil {
			resp.Rows = rows
		}
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

// lookup is the enabled team by slug, or nil, and every other holder.
func (d OnboardDeps) lookup(slug string) (team *config.Team, others []*config.Team) {
	for _, t := range d.Teams {
		if t.Slug == slug {
			team = t
		}
	}
	holders := d.Holders
	if holders == nil {
		holders = d.Teams
	}
	for _, t := range holders {
		if t.Slug != slug {
			others = append(others, t)
		}
	}
	return team, others
}

// decodeStrict reads the body with kit's bound (413 over it, 400 for a body
// that is not one JSON value), then maps it onto into refusing unknown
// fields and wrong types with 422.
func decodeStrict(w http.ResponseWriter, r *http.Request, into any) bool {
	var raw json.RawMessage
	if !httpx.DecodeJSONWith(w, r, &raw, maxBodyBytes,
		httpx.DecodeOptions{BadRequest: "body must be a single JSON object"}) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		httpx.WriteError(w, http.StatusUnprocessableEntity, err.Error())
		return false
	}
	return true
}

// formatError is a project key or repo slug that is no Bitbucket name: a
// 400, naming the field and not the value.
type formatError struct{ msg string }

func (e *formatError) Error() string { return e.msg }

// scopesOf applies the project-scope rules to the JSON path: the key is
// trimmed and required, each repo is trimmed, blanks are dropped, and a
// present-but-empty repos list is refused. Keys and slugs must be Bitbucket
// names (config.ValidProjectKey, config.ValidRepoSlug): they become URL path
// segments and claims.
func scopesOf(in []projectScopeView) ([]config.ProjectScope, error) {
	out := make([]config.ProjectScope, 0, len(in))
	for i, p := range in {
		key := strings.TrimSpace(p.Key)
		if key == "" {
			return nil, errors.New("projects[].key must not be empty")
		}
		if !config.ValidProjectKey(key) {
			return nil, &formatError{fmt.Sprintf("projects[%d].key: %s", i, config.ProjectKeyFormat)}
		}
		scope := config.ProjectScope{Key: key}
		if p.Repos != nil {
			repos := []string{}
			for j, repo := range p.Repos {
				if repo = strings.TrimSpace(repo); repo == "" {
					continue
				}
				if !config.ValidRepoSlug(repo) {
					return nil, &formatError{fmt.Sprintf("projects[%d].repos[%d]: %s", i, j, config.RepoSlugFormat)}
				}
				repos = append(repos, repo)
			}
			if len(repos) == 0 {
				return nil, errors.New("projects[].repos must not be empty when given")
			}
			scope.Repos = repos
		}
		out = append(out, scope)
	}
	return out, nil
}

// writeError maps a domain error to a status. The onboarding package knows
// nothing about HTTP; this is the only place that translation happens.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	var unknown *onboarding.UnknownTarget
	var noClaim *onboarding.NoClaim
	var upstream *onboarding.UpstreamError
	var conflict *onboarding.ClaimConflict
	switch {
	case errors.As(err, &unknown):
		httpx.WriteError(w, http.StatusBadRequest, unknown.Error())
	case errors.As(err, &noClaim):
		httpx.WriteError(w, http.StatusBadRequest, noClaim.Error())
	case errors.As(err, &upstream):
		httpx.WriteError(w, http.StatusBadGateway, upstream.Error())
	case errors.As(err, &conflict):
		httpx.WriteJSON(w, http.StatusConflict, conflictBody{
			Error:    conflict.Error(),
			Conflict: conflictHolder{Target: conflict.Target(), Team: conflict.OtherTeam},
		})
	default:
		httpx.ServerError(w, r, fmt.Errorf("onboard: %w", err), "Internal Server Error")
	}
}
