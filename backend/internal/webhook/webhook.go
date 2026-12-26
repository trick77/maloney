// Package webhook takes Bitbucket Data Center's deliveries for a team's
// report PRs: a reply with the mute phrase under a finding's comment mutes
// that finding, and a merged, declined or deleted report PR is recorded as
// closed. Nothing else is acted on.
package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/secret"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/onboarding"
	"github.com/trick77/maloney/internal/store"
)

// Route is the pattern Handler is mounted under.
const Route = "POST " + onboarding.WebhookPath + "{team}"

// maxBodyBytes bounds the read, which happens before the signature check: the
// webhook URL is no secret, every project admin sees it.
const maxBodyBytes = 1 << 20

// DefaultPostTimeout bounds the confirmation reply. It is posted inline,
// before the response: Bitbucket waits for it, so it is kept short.
const DefaultPostTimeout = 10 * time.Second

// giveBackTimeout bounds handing a thread's claim back after a failed post.
const giveBackTimeout = 5 * time.Second

// Replier is a team's Bitbucket client as the handler uses it: the one
// confirmation reply.
type Replier interface {
	ReplyToComment(ctx context.Context, project, repo string, prID, parentCommentID int, text string) (int, error)
}

// ClientFactory is the Replier on team's bot account.
type ClientFactory func(team *config.Team) (Replier, error)

// Clients is the production factory: bitbucket.New on the team's account,
// one client per team, built on first use and kept (each holds its own
// connection pool).
func Clients(log *slog.Logger) ClientFactory {
	var mu sync.Mutex
	clients := map[string]Replier{}
	return func(team *config.Team) (Replier, error) {
		mu.Lock()
		defer mu.Unlock()
		if c, ok := clients[team.Slug]; ok {
			return c, nil
		}
		c, err := bitbucket.New(team.Slug, team.Forge, log)
		if err != nil {
			return nil, err
		}
		clients[team.Slug] = c
		return c, nil
	}
}

// ClaimLister is the store's view of a team's claims (store.Claims).
type ClaimLister interface {
	ClaimsOn(ctx context.Context, teamSlug, server string) ([]config.ProjectScope, error)
}

// Deps is what Handler needs.
type Deps struct {
	// Teams are the enabled teams, Disabled the rest by slug with the reason
	// (config.Config's two fields).
	Teams    []*config.Team
	Disabled map[string]string
	DB       *sql.DB
	// Claims adds a team's claimed projects to its teams.yaml ones: a repo
	// the team holds neither way is never acted on.
	Claims    ClaimLister
	Bitbucket ClientFactory
	// IsMute tells a mute reply; nil is DefaultIsMute.
	IsMute func(text string) bool
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// PostTimeout bounds the confirmation reply; 0 is DefaultPostTimeout.
	PostTimeout time.Duration
	Log         *slog.Logger
}

// result is the 200's body. A struct, not a map: the keys stay in this order.
type result struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

func ignored(reason string) result { return result{Status: "ignored", Reason: reason} }

// Handler is POST /webhooks/bitbucket/{team}. The team comes from the path,
// proven by the HMAC over the raw body with the team's webhook secret; the
// repo the payload names must be one the team holds.
func Handler(d Deps) http.Handler {
	if d.Log == nil {
		d.Log = slog.New(slog.DiscardHandler)
	}
	if d.IsMute == nil {
		d.IsMute = DefaultIsMute
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.PostTimeout <= 0 {
		d.PostTimeout = DefaultPostTimeout
	}
	return httpx.MaxBody(maxBodyBytes)(http.HandlerFunc(d.serve))
}

func (d Deps) serve(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("team")
	ctx := logging.With(r.Context(), "team", slug)
	r = r.WithContext(ctx)

	// 404 and 503 before auth, as on /onboard: neither leaks a secret.
	team := d.lookup(slug)
	if team == nil {
		if reason, ok := d.Disabled[slug]; ok {
			d.Log.WarnContext(ctx, "webhook_rejected_team_disabled", "reason", reason)
			httpx.WriteError(w, http.StatusServiceUnavailable,
				"team "+slug+" is disabled, see the maloney startup log")
			return
		}
		httpx.WriteError(w, http.StatusNotFound, "unknown team")
		return
	}

	// Bitbucket's "Test connection". Answered before the body is read; it
	// leaks nothing but that the team exists, which the 404 above tells too.
	if r.Header.Get("X-Event-Key") == "diagnostics:ping" {
		httpx.WriteJSON(w, http.StatusOK, result{Status: "ok"})
		return
	}

	// The raw bytes: the HMAC covers exactly these. Nothing in them is read
	// before the signature holds.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			d.Log.WarnContext(ctx, "webhook_refused", "reason", "body over the cap", "limit_bytes", maxBodyBytes)
			httpx.WriteError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		httpx.WriteError(w, http.StatusBadRequest, "could not read body")
		return
	}
	// Logged at warn: the access log keeps a 401 quiet, and a team whose
	// secret drifted would otherwise stop muting without a trace.
	sig, ok := strings.CutPrefix(r.Header.Get("X-Hub-Signature"), "sha256=")
	if !ok {
		d.Log.WarnContext(ctx, "webhook_refused", "reason", "missing signature")
		httpx.WriteError(w, http.StatusUnauthorized, "X-Hub-Signature: sha256=<hex> required")
		return
	}
	if !secret.Match(sig, sign(body, team.WebhookSecret)) {
		d.Log.WarnContext(ctx, "webhook_refused", "reason", "invalid signature")
		httpx.WriteError(w, http.StatusUnauthorized, "invalid signature")
		return
	}

	p, err := decode(body)
	if err != nil {
		d.Log.WarnContext(ctx, "webhook_refused", "reason", "invalid payload", logging.Err(err))
		httpx.WriteError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if !handled[p.EventKey] {
		d.Log.DebugContext(ctx, "webhook_ignored", "event", p.EventKey)
		httpx.WriteJSON(w, http.StatusOK, ignored("unhandled event"))
		return
	}

	// The signature proves the sender holds this team's secret, not that the
	// repo is the team's: without this check one team could act on another
	// team's repo by naming it in a body it signs.
	project, repo := p.projectRepo()
	if project == "" || repo == "" {
		d.Log.WarnContext(ctx, "webhook_ignored", "event", p.EventKey, "pr", p.PullRequest.ID, "reason", "no repository")
		httpx.WriteJSON(w, http.StatusOK, ignored("missing repository"))
		return
	}
	holds, err := d.holds(ctx, team, project, repo)
	if err != nil {
		httpx.ServerError(w, r, fmt.Errorf("webhook: %w", err), "Internal Server Error")
		return
	}
	if !holds {
		d.Log.WarnContext(ctx, "webhook_ignored", "event", p.EventKey, "project", project, "repo", repo,
			"reason", "repository not held by the team")
		httpx.WriteJSON(w, http.StatusOK, ignored("repository not held by this team"))
		return
	}

	ev := event{team: team, project: project, repo: repo, p: p}
	if p.EventKey == EventCommentAdded {
		d.commentAdded(w, r, ev)
		return
	}
	d.prClosed(w, r, ev)
}

// event is an authenticated delivery on a repo the team holds.
type event struct {
	team          *config.Team
	project, repo string
	p             *payload
}

// closedStates maps the closing events to the PR row state.
var closedStates = map[string]string{
	EventMerged:   store.PRMerged,
	EventDeclined: store.PRDeclined,
	EventDeleted:  store.PRDeleted,
}

// prClosed records a report PR merged, declined or deleted. A PR that is not
// ours, or one in that state already (a redelivery), changes nothing.
func (d Deps) prClosed(w http.ResponseWriter, r *http.Request, ev event) {
	ctx := r.Context()
	state := closedStates[ev.p.EventKey]
	prID := ev.p.PullRequest.ID
	pr, err := store.PRByForgeID(ctx, d.DB, ev.team.Slug, ev.project, ev.repo, prID)
	if err != nil {
		httpx.ServerError(w, r, fmt.Errorf("webhook: pr lookup: %w", err), "Internal Server Error")
		return
	}
	if pr == nil {
		d.Log.DebugContext(ctx, "webhook_ignored", "event", ev.p.EventKey, "project", ev.project, "repo", ev.repo,
			"pr", prID, "reason", "not a report PR")
		httpx.WriteJSON(w, http.StatusOK, ignored("not a report pull request"))
		return
	}
	if pr.State == state {
		httpx.WriteJSON(w, http.StatusOK, ignored("pull request already "+state))
		return
	}
	// pr.ID is the prs row, never Bitbucket's PR id.
	if err := store.SetPRState(ctx, d.DB, pr.ID, state, d.Now()); err != nil {
		httpx.ServerError(w, r, fmt.Errorf("webhook: set pr state: %w", err), "Internal Server Error")
		return
	}
	d.Log.InfoContext(ctx, "report_pr_closed", "project", ev.project, "repo", ev.repo, "pr", prID, "state", state)
	httpx.WriteJSON(w, http.StatusOK, result{Status: "ok", Reason: "pull request " + state})
}

// commentAdded mutes a finding when the comment is a reply with the mute
// phrase directly under the finding's comment, then confirms once per
// thread. The bot's own comments are skipped first, so its confirmation
// never triggers anything.
func (d Deps) commentAdded(w http.ResponseWriter, r *http.Request, ev event) {
	ctx := r.Context()
	c, parent, prID := ev.p.Comment, ev.p.CommentParentID, ev.p.PullRequest.ID
	switch {
	case isBot(c.Author, ev.team.Forge.Username):
		httpx.WriteJSON(w, http.StatusOK, ignored("own comment"))
		return
	case parent <= 0:
		httpx.WriteJSON(w, http.StatusOK, ignored("not a reply"))
		return
	case !d.IsMute(c.Text):
		httpx.WriteJSON(w, http.StatusOK, ignored("not a mute reply"))
		return
	}

	// parent is a Bitbucket comment id. One comment can stand for several
	// findings: the report links an overlapping finding to the comment that
	// holds it instead of posting it again. The reply mutes them all.
	fs, err := store.FindingsByComment(ctx, d.DB, ev.team.Slug, ev.project, ev.repo, prID, parent)
	if err != nil {
		httpx.ServerError(w, r, fmt.Errorf("webhook: finding lookup: %w", err), "Internal Server Error")
		return
	}
	if len(fs) == 0 {
		d.Log.DebugContext(ctx, "webhook_ignored", "project", ev.project, "repo", ev.repo, "pr", prID,
			"comment", c.ID, "parent", parent, "reason", "parent is no finding comment")
		httpx.WriteJSON(w, http.StatusOK, ignored("not a reply to a finding"))
		return
	}
	mutedBy := c.Author.Slug
	if mutedBy == "" {
		mutedBy = c.Author.Name
	}
	now := d.Now()
	ids := make([]int64, len(fs))
	for i, f := range fs {
		ids[i] = f.ID
	}
	created, err := store.InsertMutes(ctx, d.DB, ids, prID, c.ID, mutedBy, now)
	if err != nil {
		httpx.ServerError(w, r, fmt.Errorf("webhook: mute findings of comment %d: %w", parent, err), "Internal Server Error")
		return
	}
	for _, id := range created {
		d.Log.InfoContext(ctx, "finding_muted", "project", ev.project, "repo", ev.repo, "pr", prID,
			"finding", id, "comment", c.ID)
	}

	// One confirmation per thread, keyed on the finding's comment. Gated on
	// the claim alone, not on created: a post that failed gave its claim
	// back, and the redelivery must post it then.
	claimed, err := store.RecordNotice(ctx, d.DB, ev.team.Slug, ev.project, ev.repo, prID, parent, now)
	if err != nil {
		httpx.ServerError(w, r, fmt.Errorf("webhook: record notice: %w", err), "Internal Server Error")
		return
	}
	if !claimed {
		httpx.WriteJSON(w, http.StatusOK, result{Status: "ok", Reason: "muted"})
		return
	}
	if err := d.confirm(ctx, ev, prID, c.ID, parent); err != nil {
		// The mute stands and the claim is back: a delivery of the same
		// event again (Bitbucket's retry, or a resend from its webhook
		// history) posts the confirmation then. The non-2xx marks the
		// delivery failed there.
		d.Log.WarnContext(ctx, "mute_confirmation_failed", "project", ev.project, "repo", ev.repo, "pr", prID,
			"comment", c.ID, logging.Err(err))
		httpx.WriteError(w, http.StatusBadGateway, "muted, confirmation not posted")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, result{Status: "ok", Reason: "muted"})
}

// confirm posts the confirmation under the mute reply, and gives the
// thread's claim back when the post fails, so the next delivery retries.
// Detached from the request: a client gone mid-post must not leave the claim
// behind. A thread resolved since keeps its claim: it never takes a reply.
func (d Deps) confirm(ctx context.Context, ev event, prID int, replyID, root int64) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), d.PostTimeout)
	defer cancel()
	err := d.post(ctx, ev, prID, replyID)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, forge.ErrThreadResolved):
		d.Log.InfoContext(ctx, "mute_confirmation_skipped", "project", ev.project, "repo", ev.repo, "pr", prID,
			"comment", replyID, "reason", "thread resolved")
		return nil
	}
	// Its own deadline: a post that timed out has spent the one above.
	dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), giveBackTimeout)
	defer dcancel()
	if derr := store.DeleteNotice(dctx, d.DB, ev.team.Slug, ev.project, ev.repo, prID, root); derr != nil {
		return errors.Join(err, derr)
	}
	return err
}

func (d Deps) post(ctx context.Context, ev event, prID int, replyID int64) error {
	bb, err := d.Bitbucket(ev.team)
	if err != nil {
		return fmt.Errorf("bitbucket client: %w", err)
	}
	_, err = bb.ReplyToComment(ctx, ev.project, ev.repo, prID, int(replyID), confirmation(ev.team.Language))
	return err
}

// lookup is the enabled team by slug, or nil.
func (d Deps) lookup(slug string) *config.Team {
	for _, t := range d.Teams {
		if t.Slug == slug {
			return t
		}
	}
	return nil
}

// holds reports whether the team holds the repo through teams.yaml or a
// claim on its current server. Project keys and repo slugs compare without
// case, as Bitbucket's do; exclude_repos is not applied: a report PR opened
// before a pattern was set must still be recorded closed.
func (d Deps) holds(ctx context.Context, team *config.Team, project, repo string) (bool, error) {
	claims, err := d.Claims.ClaimsOn(ctx, team.Slug, team.Forge.BaseURL)
	if err != nil {
		return false, fmt.Errorf("list claims: %w", err)
	}
	for _, s := range onboarding.Union(team.Projects, claims) {
		if strings.EqualFold(s.Key, project) && (s.Repos == nil || config.HasRepo(s.Repos, repo)) {
			return true, nil
		}
	}
	return false, nil
}

// isBot reports whether u is the team's bot account.
func isBot(u user, bot string) bool {
	return bot != "" && (strings.EqualFold(u.Name, bot) || strings.EqualFold(u.Slug, bot))
}

// sign is Bitbucket's X-Hub-Signature digest of body under secret: the
// lowercase hex HMAC-SHA256, without the "sha256=" prefix. Compared as a
// string, so uppercase hex fails rather than decoding to the same bytes.
func sign(body []byte, key string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
