package webhook

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/github"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/store"
)

const (
	testSlug   = "platform"
	testSecret = "team-secret"
	testBot    = "platform-bot"
	otherSlug  = "payments"
	// Bitbucket's ids: the report PR and the finding's comment on it.
	testPRID       = 42
	findingComment = 501
)

// Bitbucket's event keys.
const (
	EventCommentAdded = "pr:comment:added"
	EventMerged       = "pr:merged"
	EventDeclined     = "pr:declined"
	EventDeleted      = "pr:deleted"
)

var t0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// fakeBB is the forge's comment endpoint, Bitbucket's or GitHub's: it records
// each reply and answers with failStatus/failBody while those are set.
type fakeBB struct {
	mu         sync.Mutex
	replies    []reply
	failStatus int
	failBody   string
	nextID     int
	// block, while set, holds every request until it is closed.
	block chan struct{}
}

type reply struct {
	Path   string
	Text   string
	Parent int
}

func (f *fakeBB) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var body struct {
		Text   string `json:"text"`
		Parent struct {
			ID int `json:"id"`
		} `json:"parent"`
		// GitHub's names for the same two.
		Body      string `json:"body"`
		InReplyTo int    `json:"in_reply_to"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Body != "" {
		body.Text, body.Parent.ID = body.Body, body.InReplyTo
	}
	f.replies = append(f.replies, reply{Path: r.Method + " " + r.URL.Path, Text: body.Text, Parent: body.Parent.ID})
	if f.failStatus != 0 {
		w.WriteHeader(f.failStatus)
		_, _ = io.WriteString(w, f.failBody)
		return
	}
	f.nextID++
	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprintf(w, `{"id":%d}`, 9000+f.nextID)
}

func (f *fakeBB) fail(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failStatus, f.failBody = status, body
}

func (f *fakeBB) got() []reply {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]reply(nil), f.replies...)
}

type harness struct {
	h       http.Handler
	db      *sql.DB
	bb      *fakeBB
	logs    *bytes.Buffer
	now     time.Time
	finding int64 // the platform team's finding, posted as findingComment in PLAT/svc#42
	prRow   int64 // its prs row
	other   int64 // the payments team's finding, same ids in PAY/svc#42
	team    *config.Team
}

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

// seed stores a critical finding reported as comment findingComment in the
// team's report PR testPRID on project/repo; returns the finding and the
// prs row.
func seed(t *testing.T, db *sql.DB, team, project, repo string) (finding, prRow int64) {
	t.Helper()
	ctx := t.Context()
	ids, err := store.InsertFindings(ctx, db, []store.Finding{{
		ScanID: 1, TeamSlug: team, Project: project, Repo: repo, Day: "2026-12-14",
		File: "api/orders.go", Line: 3, EndLine: 3, Category: "injection", Headline: "h", Explanation: "e",
		Attack: "a", Evidence: []string{"db.Query(q)"}, EvidenceHashes: []string{"h1"}, Related: []string{},
		Proof: []string{}, Fingerprint: "fp", Status: store.FindingCritical,
	}})
	if err != nil {
		t.Fatal(err)
	}
	row, err := store.InsertPR(ctx, db, store.NewPR{TeamSlug: team, Project: project, Repo: repo,
		Branch: "maloney/security-scan-2026-12-14", CommitID: "c1"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPROpened(ctx, db, row, testPRID, t0); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkReported(ctx, db, ids[0], row, findingComment, t0); err != nil {
		t.Fatal(err)
	}
	return ids[0], row
}

// newHarness wires the platform team (PLAT in teams.yaml, EXTRA/claimed by
// claim), the payments team owning PAY, and a disabled team.
func newHarness(t *testing.T, tweak func(*config.Team)) *harness {
	t.Helper()
	db := openDB(t)
	bb := &fakeBB{}
	srv := httptest.NewServer(bb)
	t.Cleanup(srv.Close)

	team := &config.Team{
		Slug: testSlug, WebhookSecret: testSecret, Language: config.DE,
		Projects: []config.ProjectScope{{Key: "PLAT"}},
		Forge:    config.Forge{BaseURL: srv.URL, Token: "bot-token", Username: testBot},
	}
	if tweak != nil {
		tweak(team)
	}
	other := &config.Team{
		Slug: otherSlug, WebhookSecret: "pay-secret", Language: config.EN,
		Projects: []config.ProjectScope{{Key: "PAY"}},
		Forge:    config.Forge{BaseURL: srv.URL, Token: "pay-token", Username: "payments-bot"},
	}
	claims := store.NewClaims(db)
	if _, err := claims.AddClaims(t.Context(), testSlug, srv.URL,
		[]config.ProjectScope{{Key: "EXTRA", Repos: []string{"claimed"}}}, "team:"+testSlug); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	log := slog.New(logging.NewSplunkHandler(&logs, slog.LevelDebug, "maloney", "test"))
	finding, prRow := seed(t, db, testSlug, "PLAT", "svc")
	otherFinding, _ := seed(t, db, otherSlug, "PAY", "svc")
	h := &harness{db: db, bb: bb, logs: &logs, now: t0.Add(time.Hour), finding: finding, prRow: prRow,
		other: otherFinding, team: team}
	h.h = Handler(Deps{
		Teams:    []*config.Team{team, other},
		Disabled: map[string]string{"legacy": "webhook_secret_env: environment variable X is not set"},
		DB:       db,
		Claims:   claims,
		Forge: func(tm *config.Team) (Forge, error) {
			if tm.Forge.Kind == config.KindGitHub {
				return github.New(tm.Slug, tm.Forge, log)
			}
			return bitbucket.New(tm.Slug, tm.Forge, log)
		},
		Now: func() time.Time { return h.now },
		Log: log,
	})
	return h
}

// payloadJSON is a delivery for event on project/repo#42, the repository on
// both refs as Bitbucket sends it.
func payloadJSON(event, project, repo, extra string) []byte {
	return []byte(fmt.Sprintf(`{"eventKey":%q,
		"pullRequest":{"id":%d,"title":"Security scan","state":"OPEN",
		"fromRef":{"id":"refs/heads/maloney/security-scan-2026-12-14","displayId":"maloney/security-scan-2026-12-14",
			"latestCommit":"src1","repository":{"slug":%q,"project":{"key":%q}}},
		"toRef":{"id":"refs/heads/main","displayId":"main","latestCommit":"dst1",
			"repository":{"slug":%q,"project":{"key":%q}}},
		"author":{"user":{"name":%q}}}%s}`, event, testPRID, repo, project, repo, project, testBot, extra))
}

func comment(id, parent int, author, text string) string {
	return fmt.Sprintf(`,"commentParentId":%d,"comment":{"id":%d,"text":%q,"author":{"name":%q,"slug":%q}}`,
		parent, id, text, author, strings.ToLower(author))
}

func muteReply(text string) []byte {
	return payloadJSON(EventCommentAdded, "PLAT", "svc", comment(7, findingComment, "Bob", text))
}

func signature(body []byte, key string) string { return "sha256=" + sign(body, key) }

func (h *harness) post(t *testing.T, slug string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/webhooks/"+slug, bytes.NewReader(body))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	mux := http.NewServeMux()
	mux.Handle(Route, h.h)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func (h *harness) signed(t *testing.T, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	return h.post(t, testSlug, body, map[string]string{
		"X-Hub-Signature": signature(body, testSecret), "X-Event-Key": peekEvent(body)})
}

func peekEvent(body []byte) string {
	var p struct {
		EventKey string `json:"eventKey"`
	}
	_ = json.Unmarshal(body, &p)
	return p.EventKey
}

func wantBody(t *testing.T, w *httptest.ResponseRecorder, code int, want map[string]any) {
	t.Helper()
	if w.Code != code {
		t.Errorf("status = %d, want %d (body %s)", w.Code, code, w.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("body = %#v, want %#v", got, want)
	}
}

func ok(reason string) map[string]any { return map[string]any{"status": "ok", "reason": reason} }
func ignore(reason string) map[string]any {
	return map[string]any{"status": "ignored", "reason": reason}
}
func errBody(msg string) map[string]any    { return map[string]any{"error": msg} }
func (h *harness) muted(t *testing.T) bool { return h.status(t, h.finding) == store.FindingMuted }

func (h *harness) status(t *testing.T, findingID int64) string {
	t.Helper()
	var s string
	if err := h.db.QueryRowContext(t.Context(), `SELECT status FROM findings WHERE id = ?`, findingID).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *harness) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (h *harness) pr(t *testing.T) *store.PR {
	t.Helper()
	p, err := store.PRByForgeID(t.Context(), h.db, testSlug, "PLAT", "svc", testPRID)
	if err != nil || p == nil {
		t.Fatalf("pr = %+v, %v", p, err)
	}
	return p
}

// --- routing, signature, payload ---------------------------------------------

func TestStatusCodes(t *testing.T) {
	body := payloadJSON(EventMerged, "PLAT", "svc", "")
	good := signature(body, testSecret)
	cases := []struct {
		name    string
		slug    string
		body    []byte
		headers map[string]string
		code    int
		want    map[string]any
	}{
		{"unknown team", "nope", body, map[string]string{"X-Hub-Signature": good}, 404, errBody("unknown team")},
		{"disabled team", "legacy", body, map[string]string{"X-Hub-Signature": good}, 503,
			errBody("team legacy is disabled, see the maloney startup log")},
		{"disabled team, even the ping", "legacy", nil, map[string]string{"X-Event-Key": "diagnostics:ping"}, 503,
			errBody("team legacy is disabled, see the maloney startup log")},
		{"ping, unsigned, body never read", testSlug, []byte("not json"),
			map[string]string{"X-Event-Key": "diagnostics:ping"}, 200, map[string]any{"status": "ok"}},
		{"missing signature", testSlug, body, nil, 401, errBody("X-Hub-Signature: sha256=<hex> required")},
		{"signature without the sha256 prefix", testSlug, body,
			map[string]string{"X-Hub-Signature": strings.TrimPrefix(good, "sha256=")}, 401,
			errBody("X-Hub-Signature: sha256=<hex> required")},
		{"another team's secret", testSlug, body, map[string]string{"X-Hub-Signature": signature(body, "pay-secret")},
			401, errBody("invalid signature")},
		// Only the digest is uppercased: the prefix stays, so the case proves
		// the hex compare, not the prefix check.
		{"uppercase hex", testSlug, body,
			map[string]string{"X-Hub-Signature": "sha256=" + strings.ToUpper(sign(body, testSecret))},
			401, errBody("invalid signature")},
		{"signature over other bytes", testSlug, body,
			map[string]string{"X-Hub-Signature": signature(payloadJSON(EventDeclined, "PLAT", "svc", ""), testSecret)},
			401, errBody("invalid signature")},
		// Unparseable but wrongly signed: refused for the signature, the body
		// is never parsed before it.
		{"garbage, wrong signature", testSlug, []byte("{nope"), map[string]string{"X-Hub-Signature": good},
			401, errBody("invalid signature")},
		{"garbage, signed", testSlug, []byte("{nope"),
			map[string]string{"X-Hub-Signature": signature([]byte("{nope"), testSecret)}, 400, errBody("invalid payload")},
		{"no eventKey", testSlug, []byte(`{}`), map[string]string{"X-Hub-Signature": signature([]byte(`{}`), testSecret)},
			400, errBody("invalid payload")},
		{"comment event without a comment", testSlug, payloadJSON(EventCommentAdded, "PLAT", "svc", ""),
			map[string]string{"X-Hub-Signature": signature(payloadJSON(EventCommentAdded, "PLAT", "svc", ""), testSecret)},
			400, errBody("invalid payload")},
		{"non-PR event", testSlug, []byte(`{"eventKey":"repo:refs_changed","changes":[]}`),
			map[string]string{"X-Hub-Signature": signature([]byte(`{"eventKey":"repo:refs_changed","changes":[]}`), testSecret)},
			200, ignore("unhandled event")},
		{"reopened: not subscribed", testSlug, payloadJSON("pr:reopened", "PLAT", "svc", ""),
			map[string]string{"X-Hub-Signature": signature(payloadJSON("pr:reopened", "PLAT", "svc", ""), testSecret)},
			200, ignore("unhandled event")},
		{"no repository", testSlug, []byte(`{"eventKey":"pr:merged","pullRequest":{"id":42}}`),
			map[string]string{"X-Hub-Signature": signature([]byte(`{"eventKey":"pr:merged","pullRequest":{"id":42}}`), testSecret)},
			200, ignore("missing repository")},
		{"merged", testSlug, body, map[string]string{"X-Hub-Signature": good}, 200, ok("pull request merged")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil)
			w := h.post(t, c.slug, c.body, c.headers)
			wantBody(t, w, c.code, c.want)
			if c.code != 200 || c.name != "merged" {
				if p := h.pr(t); p.State != store.PROpen {
					t.Errorf("pr state = %s after a refused or ignored delivery", p.State)
				}
			}
		})
	}
}

// The HMAC covers the raw bytes, whitespace included: a trailing newline is
// part of what Bitbucket signed.
func TestSignatureCoversRawBytes(t *testing.T) {
	h := newHarness(t, nil)
	body := append(payloadJSON(EventDeclined, "PLAT", "svc", ""), '\n', ' ')
	wantBody(t, h.signed(t, body), 200, ok("pull request declined"))
}

func TestBodyOverTheCapIs413(t *testing.T) {
	h := newHarness(t, nil)
	body := bytes.Repeat([]byte("x"), maxBodyBytes+1)
	w := h.post(t, testSlug, body, map[string]string{"X-Hub-Signature": signature(body, testSecret)})
	wantBody(t, w, http.StatusRequestEntityTooLarge, errBody("request body too large"))
}

// --- PR state ----------------------------------------------------------------

func TestPRClosed(t *testing.T) {
	for _, c := range []struct{ event, state string }{
		{EventMerged, store.PRMerged}, {EventDeclined, store.PRDeclined}, {EventDeleted, store.PRDeleted},
	} {
		t.Run(c.event, func(t *testing.T) {
			h := newHarness(t, nil)
			body := payloadJSON(c.event, "PLAT", "svc", "")
			wantBody(t, h.signed(t, body), 200, ok("pull request "+c.state))
			p := h.pr(t)
			if p.State != c.state || p.ClosedAt == nil || !p.ClosedAt.Equal(h.now) {
				t.Fatalf("pr = %+v", p)
			}
			// Redelivered an hour later: nothing changes, closed_at included.
			closedAt := *p.ClosedAt
			h.now = h.now.Add(time.Hour)
			wantBody(t, h.signed(t, body), 200, ignore("pull request already "+c.state))
			if p := h.pr(t); p.State != c.state || !p.ClosedAt.Equal(closedAt) {
				t.Errorf("after redelivery pr = %+v", p)
			}
		})
	}
}

// A declined report PR that Bitbucket then deletes moves on to deleted.
func TestPRDeclinedThenDeleted(t *testing.T) {
	h := newHarness(t, nil)
	wantBody(t, h.signed(t, payloadJSON(EventDeclined, "PLAT", "svc", "")), 200, ok("pull request declined"))
	wantBody(t, h.signed(t, payloadJSON(EventDeleted, "PLAT", "svc", "")), 200, ok("pull request deleted"))
	if p := h.pr(t); p.State != store.PRDeleted {
		t.Errorf("state = %s", p.State)
	}
}

func TestPRNotOurs(t *testing.T) {
	h := newHarness(t, nil)
	// A PR in a repo the team holds, but no report PR of ours.
	wantBody(t, h.signed(t, payloadJSON(EventMerged, "PLAT", "web", "")), 200, ignore("not a report pull request"))
	// The claimed repo is held too.
	wantBody(t, h.signed(t, payloadJSON(EventMerged, "EXTRA", "claimed", "")), 200, ignore("not a report pull request"))
	if p := h.pr(t); p.State != store.PROpen {
		t.Errorf("state = %s", p.State)
	}
}

// The path names the platform team and the body is signed with its secret,
// but the repo is the payments team's: nothing is done to that team's PR or
// finding.
func TestWrongTeamRepo(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"merged", payloadJSON(EventMerged, "PAY", "svc", "")},
		{"mute", payloadJSON(EventCommentAdded, "PAY", "svc", comment(7, findingComment, "Bob", "false positive"))},
		{"unclaimed repo in a claimed project", payloadJSON(EventMerged, "EXTRA", "other", "")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil)
			wantBody(t, h.signed(t, c.body), 200, ignore("repository not held by this team"))
			p, err := store.PRByForgeID(t.Context(), h.db, otherSlug, "PAY", "svc", testPRID)
			if err != nil || p.State != store.PROpen {
				t.Errorf("payments pr = %+v, %v", p, err)
			}
			if s := h.status(t, h.other); s != store.FindingCritical {
				t.Errorf("payments finding = %s", s)
			}
			if n := h.count(t, "mutes"); n != 0 {
				t.Errorf("mutes = %d", n)
			}
			if got := h.bb.got(); len(got) != 0 {
				t.Errorf("replies = %+v", got)
			}
		})
	}
}

// A claim the team made on another Bitbucket server holds nothing on its
// current one: the same key there is another project.
func TestClaimOnAnotherServerHoldsNothing(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := store.NewClaims(h.db).AddClaims(t.Context(), testSlug, "https://old.test",
		[]config.ProjectScope{{Key: "OLD"}}, "team:"+testSlug); err != nil {
		t.Fatal(err)
	}
	wantBody(t, h.signed(t, payloadJSON(EventMerged, "OLD", "svc", "")), 200, ignore("repository not held by this team"))
}

// The project key compares without case for ownership; the store is asked
// with the payload's spelling, Bitbucket's own.
func TestProjectKeyCase(t *testing.T) {
	h := newHarness(t, func(tm *config.Team) { tm.Projects = []config.ProjectScope{{Key: "plat"}} })
	wantBody(t, h.signed(t, payloadJSON(EventMerged, "PLAT", "svc", "")), 200, ok("pull request merged"))
}

// A repo listed as `Svc` in teams.yaml is the repo Bitbucket sends as `svc`:
// the mute reply on its report PR works.
func TestRepoSlugCase(t *testing.T) {
	h := newHarness(t, func(tm *config.Team) {
		tm.Projects = []config.ProjectScope{{Key: "PLAT", Repos: []string{"Svc"}}}
	})
	wantBody(t, h.signed(t, muteReply("False positive.")), 200, ok("muted"))
	if !h.muted(t) {
		t.Error("finding not muted")
	}
}

// --- mute --------------------------------------------------------------------

func TestMute(t *testing.T) {
	h := newHarness(t, nil)
	body := muteReply("False positive.")
	wantBody(t, h.signed(t, body), 200, ok("muted"))
	if !h.muted(t) {
		t.Fatal("finding not muted")
	}
	ms, err := store.RepoMutes(t.Context(), h.db, testSlug, "PLAT", "svc")
	if err != nil || len(ms) != 1 {
		t.Fatalf("mutes = %+v, %v", ms, err)
	}
	if m := ms[0]; m.FindingID != h.finding || m.PRID != testPRID || m.CommentID != 7 || m.MutedBy != "bob" || m.Reason != nil ||
		!m.CreatedAt.Equal(h.now) {
		t.Errorf("mute = %+v", m)
	}
	want := []reply{{Path: "POST /rest/api/1.0/projects/PLAT/repos/svc/pull-requests/42/comments",
		Text: confirmation(config.DE), Parent: 7}}
	if got := h.bb.got(); !reflect.DeepEqual(got, want) {
		t.Errorf("replies = %+v, want %+v", got, want)
	}

	// Redelivered: nothing new stored, nothing posted.
	h.now = h.now.Add(time.Hour)
	wantBody(t, h.signed(t, body), 200, ok("muted"))
	if n := h.count(t, "mutes"); n != 1 {
		t.Errorf("mutes = %d", n)
	}
	if got := h.bb.got(); len(got) != 1 {
		t.Errorf("replies after redelivery = %+v", got)
	}

	// A second person replying the phrase in the same thread: no second
	// confirmation.
	second := payloadJSON(EventCommentAdded, "PLAT", "svc", comment(8, findingComment, "carol", "Fehlalarm"))
	wantBody(t, h.signed(t, second), 200, ok("muted"))
	if got := h.bb.got(); len(got) != 1 {
		t.Errorf("replies after a second mute = %+v", got)
	}

	// No log line carries the secret, a signature or a comment text.
	logs := h.logs.String()
	for _, banned := range []string{testSecret, sign(body, testSecret), "False positive", "Fehlalarm"} {
		if strings.Contains(logs, banned) {
			t.Errorf("logs carry %q:\n%s", banned, logs)
		}
	}
	if !strings.Contains(logs, "finding_muted") || !strings.Contains(logs, `"team":"`+testSlug+`"`) {
		t.Errorf("logs lack the mute line with team=:\n%s", logs)
	}
}

// A finding the report linked to an existing comment (it overlaps the one
// posted there) is muted by the same reply, each with a mute on its own
// evidence hashes; the thread still gets one confirmation.
func TestMuteCoversEveryFindingBehindTheComment(t *testing.T) {
	h := newHarness(t, nil)
	ctx := t.Context()
	ids, err := store.InsertFindings(ctx, h.db, []store.Finding{{
		ScanID: 2, TeamSlug: testSlug, Project: "PLAT", Repo: "svc", Day: "2026-12-15",
		File: "api/orders.go", Line: 4, EndLine: 4, Category: "injection", Headline: "h", Explanation: "e",
		Attack: "a", Evidence: []string{"q := r.URL.Query()"}, EvidenceHashes: []string{"h3"},
		Related: []string{}, Proof: []string{}, Fingerprint: "fp2", Status: store.FindingCritical,
	}})
	if err != nil {
		t.Fatal(err)
	}
	linked := ids[0]
	if err := store.MarkReported(ctx, h.db, linked, h.prRow, findingComment, t0); err != nil {
		t.Fatal(err)
	}

	wantBody(t, h.signed(t, muteReply("false positive")), 200, ok("muted"))
	for _, id := range []int64{h.finding, linked} {
		if s := h.status(t, id); s != store.FindingMuted {
			t.Errorf("finding %d status = %s, want muted", id, s)
		}
	}
	ms, err := store.RepoMutes(ctx, h.db, testSlug, "PLAT", "svc")
	if err != nil || len(ms) != 2 {
		t.Fatalf("mutes = %+v, %v", ms, err)
	}
	byFinding := map[int64][]string{}
	for _, m := range ms {
		byFinding[m.FindingID] = m.EvidenceHashes
	}
	// h1 is only the first finding's: muting the newest alone would leave a
	// later finding quoting h1 unmuted.
	if !reflect.DeepEqual(byFinding[h.finding], []string{"h1"}) || !reflect.DeepEqual(byFinding[linked], []string{"h3"}) {
		t.Errorf("mute hashes = %v", byFinding)
	}
	if got := h.bb.got(); len(got) != 1 {
		t.Errorf("replies = %+v, want one confirmation", got)
	}
	// A redelivery mutes nothing twice and posts nothing.
	wantBody(t, h.signed(t, muteReply("false positive")), 200, ok("muted"))
	if n := h.count(t, "mutes"); n != 2 || len(h.bb.got()) != 1 {
		t.Errorf("after redelivery: mutes = %d, replies = %d", n, len(h.bb.got()))
	}
}

func TestMuteConfirmationInEnglish(t *testing.T) {
	h := newHarness(t, func(tm *config.Team) { tm.Language = config.EN })
	wantBody(t, h.signed(t, muteReply("false positive")), 200, ok("muted"))
	if got := h.bb.got(); len(got) != 1 || got[0].Text != confirmation(config.EN) {
		t.Errorf("replies = %+v", got)
	}
}

func TestMuteIgnored(t *testing.T) {
	cases := []struct {
		name, extra, reason string
	}{
		{"bot's own reply", comment(7, findingComment, testBot, "false positive"), "own comment"},
		{"bot's own reply, slug in other case", comment(7, findingComment, "Platform-Bot", "false positive"), "own comment"},
		{"top-level comment", comment(7, 0, "bob", "false positive"), "not a reply"},
		{"reply without the phrase", comment(7, findingComment, "bob", "we sanitise this in the UI"), "not a mute reply"},
		{"phrase inside a sentence", comment(7, findingComment, "bob", "is this a false positive?"), "not a mute reply"},
		{"empty reply", comment(7, findingComment, "bob", ""), "not a mute reply"},
		{"reply under another comment", comment(7, 777, "bob", "false positive"), "not a reply to a finding"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil)
			wantBody(t, h.signed(t, payloadJSON(EventCommentAdded, "PLAT", "svc", c.extra)), 200, ignore(c.reason))
			if h.muted(t) || h.count(t, "mutes") != 0 || h.count(t, "notices") != 0 {
				t.Error("something was stored")
			}
			if got := h.bb.got(); len(got) != 0 {
				t.Errorf("replies = %+v", got)
			}
		})
	}
}

// The confirmation's post fails: the mute stands, the thread's claim is
// handed back and the 502 makes Bitbucket deliver again, which posts it.
func TestMuteConfirmationFailsThenRetried(t *testing.T) {
	h := newHarness(t, nil)
	body := muteReply("false positive")
	h.bb.fail(http.StatusInternalServerError, "boom")
	wantBody(t, h.signed(t, body), http.StatusBadGateway, errBody("muted, confirmation not posted"))
	if !h.muted(t) {
		t.Error("mute lost with the failed post")
	}
	if n := h.count(t, "notices"); n != 0 {
		t.Errorf("notices = %d, claim not handed back", n)
	}

	h.bb.fail(0, "")
	wantBody(t, h.signed(t, body), 200, ok("muted"))
	if got := h.bb.got(); len(got) != 2 || got[1].Text != confirmation(config.DE) {
		t.Errorf("replies = %+v", got)
	}
	if n := h.count(t, "notices"); n != 1 {
		t.Errorf("notices = %d", n)
	}
	wantBody(t, h.signed(t, body), 200, ok("muted"))
	if got := h.bb.got(); len(got) != 2 {
		t.Errorf("replies after the third delivery = %+v", got)
	}
}

// A post that hangs past the timeout has spent its deadline; the claim is
// still handed back, on a deadline of its own.
func TestMuteConfirmationTimesOut(t *testing.T) {
	h := newHarness(t, nil)
	release := make(chan struct{})
	h.bb.mu.Lock()
	h.bb.block = release
	h.bb.mu.Unlock()
	// Registered after the fake server's Close, so it runs first: Close
	// waits for the held handler.
	t.Cleanup(func() { close(release) })
	h.h = Handler(Deps{
		Teams: []*config.Team{h.team}, DB: h.db, Claims: store.NewClaims(h.db),
		Forge: func(tm *config.Team) (Forge, error) {
			return bitbucket.New(tm.Slug, tm.Forge, slog.New(slog.DiscardHandler))
		},
		PostTimeout: 50 * time.Millisecond,
	})
	wantBody(t, h.signed(t, muteReply("false positive")), http.StatusBadGateway, errBody("muted, confirmation not posted"))
	if !h.muted(t) {
		t.Error("mute lost with the timed-out post")
	}
	if n := h.count(t, "notices"); n != 0 {
		t.Errorf("notices = %d, claim not handed back", n)
	}
}

// A thread resolved since takes no reply, ever: the claim is kept so no
// redelivery tries again, and the delivery succeeds.
func TestMuteInResolvedThread(t *testing.T) {
	h := newHarness(t, nil)
	h.bb.fail(http.StatusBadRequest, `{"errors":[{"message":"Reply cannot be made to resolved thread"}]}`)
	wantBody(t, h.signed(t, muteReply("false positive")), 200, ok("muted"))
	if !h.muted(t) || h.count(t, "notices") != 1 {
		t.Error("mute or claim missing")
	}
}

// The forge delivers the bot's confirmation as a comment event of its own.
// MuteReply says yes to everything here, so only the author check stops it.
func TestConfirmationDeliveredBackTriggersNothing(t *testing.T) {
	h := newHarness(t, nil)
	h.h = Handler(Deps{
		Teams: []*config.Team{h.team}, DB: h.db, Claims: store.NewClaims(h.db),
		Forge: func(tm *config.Team) (Forge, error) {
			return bitbucket.New(tm.Slug, tm.Forge, slog.New(slog.DiscardHandler))
		},
		MuteReply: func(string) (string, bool) { return "", true },
	})
	wantBody(t, h.signed(t, muteReply("false positive")), 200, ok("muted"))
	replies := h.bb.got()
	if len(replies) != 1 {
		t.Fatalf("replies = %+v, want one confirmation", replies)
	}
	back := payloadJSON(EventCommentAdded, "PLAT", "svc", comment(9001, findingComment, testBot, replies[0].Text))
	wantBody(t, h.signed(t, back), 200, ignore("own comment"))
	if got := h.bb.got(); len(got) != 1 {
		t.Errorf("replies = %+v, want none after the confirmation came back", got)
	}
	if m, n := h.count(t, "mutes"), h.count(t, "notices"); m != 1 || n != 1 {
		t.Errorf("mutes = %d, notices = %d, want 1 and 1", m, n)
	}
}

func TestMuteReplyDeliveredTwiceConfirmsOnce(t *testing.T) {
	h := newHarness(t, nil)
	body := muteReply("Fehlalarm")
	for range 2 {
		wantBody(t, h.signed(t, body), 200, ok("muted"))
	}
	if got := h.bb.got(); len(got) != 1 || got[0].Text != confirmation(config.DE) {
		t.Errorf("replies = %+v, want one confirmation", got)
	}
	if m, n := h.count(t, "mutes"), h.count(t, "notices"); m != 1 || n != 1 {
		t.Errorf("mutes = %d, notices = %d, want 1 and 1", m, n)
	}
}

// --- GitHub ------------------------------------------------------------------

// GitHub's event names, as X-GitHub-Event carries them.
const (
	ghPull    = "pull_request"
	ghComment = "pull_request_review_comment"
)

func onGitHub(tm *config.Team) {
	tm.Forge.Kind = config.KindGitHub
	tm.Projects = []config.ProjectScope{{Key: "PLAT", Repos: []string{"svc"}}}
}

// ghPayload is a GitHub delivery on PLAT/svc#42, extra its other fields.
func ghPayload(action string, merged bool, extra string) []byte {
	return []byte(fmt.Sprintf(`{"action":%q,"pull_request":{"number":%d,"state":"open","merged":%t},
		"repository":{"name":"svc","full_name":"PLAT/svc","owner":{"login":"PLAT"}}%s}`, action, testPRID, merged, extra))
}

func ghReply(id int, author, text string) []byte {
	return ghPayload("created", false, fmt.Sprintf(
		`,"comment":{"id":%d,"in_reply_to_id":%d,"body":%q,"user":{"login":%q},"author_association":"COLLABORATOR"}`,
		id, findingComment, text, author))
}

func (h *harness) github(t *testing.T, event string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	return h.post(t, testSlug, body, map[string]string{
		"X-GitHub-Event": event, "X-Hub-Signature-256": signature(body, testSecret)})
}

// The mute story on GitHub: threads are flat, so the confirmation goes under
// the finding's comment, not under the reply; a redelivery, a second mute
// and the bot's own comment coming back post nothing more.
func TestGitHubMute(t *testing.T) {
	h := newHarness(t, onGitHub)
	body := ghReply(7, "Bob", "Fehlalarm")
	wantBody(t, h.github(t, ghComment, body), 200, ok("muted"))
	if !h.muted(t) {
		t.Fatal("finding not muted")
	}
	ms, err := store.RepoMutes(t.Context(), h.db, testSlug, "PLAT", "svc")
	if err != nil || len(ms) != 1 || ms[0].CommentID != 7 || ms[0].MutedBy != "Bob" {
		t.Errorf("mutes = %+v, %v", ms, err)
	}
	want := []reply{{Path: "POST /api/v3/repos/PLAT/svc/pulls/42/comments",
		Text: confirmation(config.DE), Parent: findingComment}}

	wantBody(t, h.github(t, ghComment, body), 200, ok("muted"))
	wantBody(t, h.github(t, ghComment, ghReply(8, "carol", "false positive")), 200, ok("muted"))
	wantBody(t, h.github(t, ghComment, ghReply(9001, testBot, "Fehlalarm")), 200, ignore("own comment"))
	if got := h.bb.got(); !reflect.DeepEqual(got, want) {
		t.Errorf("replies = %+v, want %+v", got, want)
	}
	if n := h.count(t, "notices"); n != 1 {
		t.Errorf("notices = %d", n)
	}
}

func TestGitHubPRClosed(t *testing.T) {
	for _, c := range []struct {
		merged bool
		state  string
	}{{true, store.PRMerged}, {false, store.PRDeclined}} {
		h := newHarness(t, onGitHub)
		body := ghPayload("closed", c.merged, "")
		wantBody(t, h.github(t, ghPull, body), 200, ok("pull request "+c.state))
		if p := h.pr(t); p.State != c.state || p.ClosedAt == nil {
			t.Errorf("pr = %+v, want %s", p, c.state)
		}
		wantBody(t, h.github(t, ghPull, body), 200, ignore("pull request already "+c.state))
	}
}

func TestGitHubSignature(t *testing.T) {
	h := newHarness(t, onGitHub)
	body := ghReply(7, "bob", "Fehlalarm")
	for name, c := range map[string]struct {
		header, value, want string
	}{
		"missing":            {"X-Other", "", "X-Hub-Signature-256: sha256=<hex> required"},
		"only the old one":   {"X-Hub-Signature", signature(body, testSecret), "X-Hub-Signature-256: sha256=<hex> required"},
		"another secret":     {"X-Hub-Signature-256", signature(body, "pay-secret"), "invalid signature"},
		"over another event": {"X-Hub-Signature-256", signature(ghPayload("closed", true, ""), testSecret), "invalid signature"},
	} {
		t.Run(name, func(t *testing.T) {
			wantBody(t, h.post(t, testSlug, body, map[string]string{"X-GitHub-Event": ghComment, c.header: c.value}),
				401, errBody(c.want))
		})
	}
	if h.muted(t) || len(h.bb.got()) != 0 {
		t.Error("a refused delivery was acted on")
	}
	wantBody(t, h.post(t, testSlug, []byte("not json"), map[string]string{"X-GitHub-Event": "ping"}), 200,
		map[string]any{"status": "ok"})
}

func TestNoForgeClientIs500(t *testing.T) {
	h := newHarness(t, nil)
	h.h = Handler(Deps{
		Teams: []*config.Team{h.team}, DB: h.db, Claims: store.NewClaims(h.db),
		Forge: func(*config.Team) (Forge, error) { return nil, errors.New("no client") },
	})
	wantBody(t, h.signed(t, muteReply("false positive")), 500, errBody("Internal Server Error"))
	if h.muted(t) {
		t.Error("finding muted")
	}
}

// The confirmations themselves never read as a mute.
func TestConfirmationIsNoMute(t *testing.T) {
	for _, lang := range []config.Lang{config.DE, config.EN} {
		if reason, mute := report.MuteReply(confirmation(lang)); mute {
			t.Errorf("MuteReply(%q) = %q, true", confirmation(lang), reason)
		}
	}
}

// A reply giving a reason mutes with it stored, and the reason is in no log;
// one that only discusses the finding mutes nothing.
func TestMuteWithReason(t *testing.T) {
	h := newHarness(t, nil)
	wantBody(t, h.signed(t, muteReply("I think this is a false positive: the proxy checks it")), 200, ignore("not a mute reply"))
	if h.muted(t) {
		t.Fatal("muted by a reply that discusses the finding")
	}
	wantBody(t, h.signed(t, muteReply("False positive: the proxy checks the role ")), 200, ok("muted"))
	ms, err := store.RepoMutes(t.Context(), h.db, testSlug, "PLAT", "svc")
	if err != nil || len(ms) != 1 || ms[0].Reason == nil || *ms[0].Reason != "the proxy checks the role" {
		t.Errorf("mutes = %+v, %v; want one with the reason", ms, err)
	}
	if logs := h.logs.String(); !strings.Contains(logs, "finding_muted") || strings.Contains(logs, "the proxy") {
		t.Errorf("logs = %s, want the mute without its reason", logs)
	}
}

// A reason that looks like a secret is not stored; the finding is muted all
// the same.
func TestMuteWithSecretReason(t *testing.T) {
	for name, why := range map[string]string{
		"assignment":  `only the test login, password = "hunter2pass"`,
		"last line":   "only the test login\npassword=hunter2pass",
		"cut in half": strings.Repeat("a ", 235) + `password = "hunter2pass-and-some-more-to-reach-the-cut"`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			wantBody(t, h.signed(t, muteReply("false positive: "+why)), 200, ok("muted"))
			ms, err := store.RepoMutes(t.Context(), h.db, testSlug, "PLAT", "svc")
			if err != nil || len(ms) != 1 || ms[0].Reason != nil || !h.muted(t) {
				t.Errorf("mutes = %+v, %v; want one without a reason", ms, err)
			}
			if logs := h.logs.String(); strings.Contains(logs, "hunter2") {
				t.Errorf("logs = %s", logs)
			}
		})
	}
}

// Deps.MuteReply replaces the default phrases.
func TestCustomMuteReply(t *testing.T) {
	h := newHarness(t, nil)
	h.h = Handler(Deps{
		Teams: []*config.Team{h.team}, DB: h.db, Claims: store.NewClaims(h.db),
		Forge: func(tm *config.Team) (Forge, error) {
			return bitbucket.New(tm.Slug, tm.Forge, slog.New(slog.DiscardHandler))
		},
		MuteReply: func(s string) (string, bool) { return "", s == "/mute" },
	})
	wantBody(t, h.signed(t, muteReply("false positive")), 200, ignore("not a mute reply"))
	wantBody(t, h.signed(t, muteReply("/mute")), 200, ok("muted"))
}
