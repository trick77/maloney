package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/onboarding"
)

const (
	testSlug   = "platform"
	testSecret = "team-secret"
	testBot    = "platform-bot"
	testServer = "https://bitbucket.test"
	testPublic = "https://maloney.test"
)

// fakeBB stands in for both the bot client and the per-request admin copy.
type fakeBB struct {
	mu        sync.Mutex
	listErr   error
	lastToken string
	hooks     []map[string]any
	created   int
}

func (f *fakeBB) GetProject(context.Context, string) error { return nil }
func (f *fakeBB) RepoInfo(_ context.Context, project, repo string) (bitbucket.Repo, error) {
	return bitbucket.Repo{Project: project, Slug: repo}, nil
}
func (f *fakeBB) BotUsername() string { return testBot }

func (f *fakeBB) WithToken(token string) onboarding.AdminClient {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastToken = token
	return f
}

func (f *fakeBB) ListWebhooks(context.Context, string, string) ([]map[string]any, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.hooks, nil
}

func (f *fakeBB) CreateWebhook(_ context.Context, _, _ string, b bitbucket.Webhook) (*bitbucket.Webhook, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created++
	b.ID = 1
	return &b, nil
}

func (f *fakeBB) UpdateWebhook(_ context.Context, _, _ string, id int, b bitbucket.Webhook) (*bitbucket.Webhook, error) {
	b.ID = id
	return &b, nil
}
func (f *fakeBB) DeleteWebhook(context.Context, string, string, int) error { return nil }
func (f *fakeBB) GrantUserPermission(context.Context, string, string, string, string) error {
	return nil
}
func (f *fakeBB) UserPermissionOn(_ context.Context, _, repo, _ string) (bitbucket.UserPermission, error) {
	if repo == "" {
		return "PROJECT_WRITE", nil
	}
	return "REPO_WRITE", nil
}
func (f *fakeBB) ListProjectRepos(context.Context, string) ([]bitbucket.Repo, error) { return nil, nil }

// memClaims is an in-memory claim store: claims per team, every claim of
// another team a conflict.
type memClaims struct {
	mu       sync.Mutex
	claims   map[string][]config.ProjectScope
	listErr  error
	conflict *onboarding.ClaimConflict
	purged   []string
}

func (m *memClaims) AddClaims(_ context.Context, team, _ string, scopes []config.ProjectScope, _ string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conflict != nil {
		return nil, m.conflict
	}
	if m.claims == nil {
		m.claims = map[string][]config.ProjectScope{}
	}
	m.claims[team] = onboarding.Union(m.claims[team], scopes)
	out := []string{}
	for _, s := range scopes {
		out = append(out, s.Key)
	}
	return out, nil
}

func (m *memClaims) RemoveClaims(_ context.Context, team string, scopes []config.ProjectScope) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []string{}
	for _, s := range scopes {
		out = append(out, s.Key)
	}
	delete(m.claims, team)
	return out, nil
}

// ClaimsOn ignores the server: every team here is on testServer.
func (m *memClaims) ClaimsOn(_ context.Context, team, _ string) ([]config.ProjectScope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listErr != nil {
		return nil, m.listErr
	}
	return m.claims[team], nil
}

func (m *memClaims) PurgeScans(_ context.Context, _, project, _ string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purged = append(m.purged, project)
	return 3, nil
}

func (m *memClaims) CountScans(context.Context, string, string, string) (int, error) { return 3, nil }

func testTeam(scopes ...config.ProjectScope) *config.Team {
	return &config.Team{
		Slug: testSlug, WebhookSecret: testSecret, Projects: scopes,
		Bitbucket: config.Bitbucket{BaseURL: testServer, Token: "bot-token", Username: testBot},
	}
}

type harness struct {
	deps OnboardDeps
	bb   *fakeBB
	cl   *memClaims
	log  bytes.Buffer
}

func newHarness(t *testing.T, scopes ...config.ProjectScope) *harness {
	t.Helper()
	h := &harness{bb: &fakeBB{}, cl: &memClaims{}}
	if scopes == nil {
		scopes = []config.ProjectScope{{Key: "PLAT"}}
	}
	h.deps = OnboardDeps{
		Teams:     []*config.Team{testTeam(scopes...)},
		Disabled:  map[string]string{"broken": "bitbucket.token_env: environment variable X is not set"},
		PublicURL: testPublic,
		Bitbucket: func(*config.Team) (Bitbucket, error) { return h.bb, nil },
		Claims:    h.cl,
		Log:       slog.New(logging.NewSplunkHandler(&h.log, slog.LevelInfo, "maloney", "test")),
	}
	return h
}

func (h *harness) post(t *testing.T, slug, auth, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(OnboardRoute, Onboard(h.deps))
	r := httptest.NewRequest(http.MethodPost, "/onboard/"+slug, strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	if token != "" {
		r.Header.Set("X-Bitbucket-Token", token)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func (h *harness) onboard(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	return h.post(t, testSlug, "Bearer "+testSecret, "caller-token", body)
}

func decode(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return out
}

func TestOnboardStatusCodes(t *testing.T) {
	cases := []struct {
		name      string
		slug      string
		auth      string
		token     string
		body      string
		publicURL string
		want      int
		msg       string
	}{
		{name: "unknown team", slug: "nope", auth: "Bearer " + testSecret, token: "t", body: `{}`,
			want: http.StatusNotFound, msg: "unknown team"},
		{name: "disabled team", slug: "broken", auth: "Bearer x", token: "t", body: `{}`,
			want: http.StatusServiceUnavailable, msg: "team broken is disabled, see the maloney startup log"},
		{name: "no bearer", auth: "", token: "t", body: `{}`, want: http.StatusUnauthorized},
		{name: "wrong secret", auth: "Bearer wrong", token: "t", body: `{}`,
			want: http.StatusUnauthorized, msg: "wrong team secret"},
		// Auth precedes everything, including the public-URL check.
		{name: "auth before public URL", auth: "Bearer wrong", token: "t", body: `{}`, publicURL: "-",
			want: http.StatusUnauthorized},
		{name: "public URL unset", token: "t", body: `{}`, publicURL: "-", want: http.StatusServiceUnavailable,
			msg: "BACKEND_PUBLIC_FQDN is not set on this instance; onboarding is disabled"},
		{name: "no caller token", body: `{}`, want: http.StatusUnauthorized,
			msg: "X-Bitbucket-Token: <your Bitbucket HTTP access token with project admin> required"},
		{name: "empty body", token: "t", body: ``, want: http.StatusBadRequest,
			msg: "body must be a single JSON object"},
		{name: "malformed", token: "t", body: `{"action":`, want: http.StatusBadRequest},
		{name: "two values", token: "t", body: `{} {}`, want: http.StatusBadRequest},
		{name: "unknown field", token: "t", body: `{"nope":1}`, want: http.StatusUnprocessableEntity,
			msg: `json: unknown field "nope"`},
		{name: "wrong type", token: "t", body: `{"dry_run":"yes"}`, want: http.StatusUnprocessableEntity},
		{name: "not an object", token: "t", body: `[]`, want: http.StatusUnprocessableEntity},
		{name: "too large", token: "t", body: `{"name":"` + strings.Repeat("x", maxBodyBytes) + `"}`,
			want: http.StatusRequestEntityTooLarge},
		{name: "bad action", token: "t", body: `{"action":"nuke"}`, want: http.StatusUnprocessableEntity,
			msg: "action must be one of status, onboard, grant-bot, remove"},
		{name: "projects with status", token: "t", body: `{"projects":[{"key":"A"}]}`,
			want: http.StatusBadRequest, msg: "projects only with onboard, grant-bot or remove"},
		{name: "projects and targets", token: "t", body: `{"action":"onboard","projects":[{"key":"A"}],"targets":["A"]}`,
			want: http.StatusBadRequest, msg: "projects and targets are exclusive"},
		{name: "blank key", token: "t", body: `{"action":"onboard","projects":[{"key":" "}]}`,
			want: http.StatusUnprocessableEntity, msg: "projects[].key must not be empty"},
		{name: "blank repos", token: "t", body: `{"action":"onboard","projects":[{"key":"A","repos":[" "]}]}`,
			want: http.StatusUnprocessableEntity, msg: "projects[].repos must not be empty when given"},
		// Keys and slugs become URL path segments and claims: only Bitbucket
		// names, refused before any Bitbucket call, the value not echoed.
		{name: "key traversal", token: "t", body: `{"action":"onboard","projects":[{"key":"X/../PAY"}]}`,
			want: http.StatusBadRequest, msg: "projects[0].key: " + config.ProjectKeyFormat},
		{name: "key escaped slash", token: "t", body: `{"action":"onboard","projects":[{"key":"A"},{"key":"X%2FPAY"}]}`,
			want: http.StatusBadRequest, msg: "projects[1].key: " + config.ProjectKeyFormat},
		{name: "personal project", token: "t", body: `{"action":"remove","projects":[{"key":"~jdoe"}]}`,
			want: http.StatusBadRequest, msg: "projects[0].key: " + config.ProjectKeyFormat},
		{name: "key digit first", token: "t", body: `{"action":"onboard","projects":[{"key":"1PAY"}]}`,
			want: http.StatusBadRequest, msg: "projects[0].key: " + config.ProjectKeyFormat},
		{name: "key too long", token: "t", body: `{"action":"onboard","projects":[{"key":"` + strings.Repeat("A", 129) + `"}]}`,
			want: http.StatusBadRequest, msg: "projects[0].key: " + config.ProjectKeyFormat},
		{name: "repo dot-dot", token: "t", body: `{"action":"onboard","projects":[{"key":"PAY","repos":["api",".."]}]}`,
			want: http.StatusBadRequest, msg: "projects[0].repos[1]: " + config.RepoSlugFormat},
		{name: "repo dot", token: "t", body: `{"action":"onboard","projects":[{"key":"PAY","repos":["."]}]}`,
			want: http.StatusBadRequest, msg: "projects[0].repos[0]: " + config.RepoSlugFormat},
		{name: "repo slash", token: "t", body: `{"action":"grant-bot","projects":[{"key":"PAY","repos":["a/b"]}]}`,
			want: http.StatusBadRequest, msg: "projects[0].repos[0]: " + config.RepoSlugFormat},
		{name: "repo query", token: "t", body: `{"action":"onboard","projects":[{"key":"PAY","repos":["a?b"]}]}`,
			want: http.StatusBadRequest, msg: "projects[0].repos[0]: " + config.RepoSlugFormat},
		// A target the team does not hold is a 400 naming what it does hold.
		{name: "unknown target", token: "t", body: `{"targets":["NOPE"]}`, want: http.StatusBadRequest,
			msg: "not held by team platform: NOPE; known: PLAT"},
		{name: "empty targets", token: "t", body: `{"targets":[]}`, want: http.StatusBadRequest,
			msg: "no targets: claim a project first (projects in the body)"},
		{name: "remove unclaimed", token: "t", body: `{"action":"remove","projects":[{"key":"OTHER"}]}`,
			want: http.StatusBadRequest, msg: "no claim on OTHER"},
		{name: "remove a teams.yaml project", token: "t", body: `{"action":"remove","projects":[{"key":"PLAT"}]}`,
			want: http.StatusBadRequest, msg: "PLAT is held through teams.yaml; only the maloney admin can drop it"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			if c.publicURL == "-" {
				h.deps.PublicURL = ""
			}
			slug, auth := c.slug, c.auth
			if slug == "" {
				slug = testSlug
			}
			if auth == "" && c.name != "no bearer" {
				auth = "Bearer " + testSecret
			}
			w := h.post(t, slug, auth, c.token, c.body)
			if w.Code != c.want {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, c.want, w.Body.String())
			}
			if c.msg != "" {
				if got := decode(t, w)["error"]; got != c.msg {
					t.Errorf("error = %q, want %q", got, c.msg)
				}
			}
		})
	}
}

// The caller's token is used for the admin calls and never the bot's.
func TestOnboardUsesTheCallersTokenForAdminCalls(t *testing.T) {
	h := newHarness(t)
	if w := h.onboard(t, `{"action":"status"}`); w.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
	}
	if h.bb.lastToken != "caller-token" {
		t.Errorf("admin token = %q, want the caller's", h.bb.lastToken)
	}
}

// Bitbucket answering with anything but 401/403 is not the caller's fault:
// the whole request aborts with a 502 rather than recording one failed row.
func TestOnboardUpstreamFailureIs502(t *testing.T) {
	h := newHarness(t)
	h.bb.listErr = &bitbucket.StatusError{Status: http.StatusInternalServerError}
	w := h.onboard(t, `{"action":"onboard","projects":[{"key":"NEW"}]}`)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (body %s)", w.Code, w.Body.String())
	}
	if got := decode(t, w)["error"]; got != "Bitbucket answered HTTP 500 on NEW" {
		t.Errorf("error = %q", got)
	}
}

// Each action adds only its own optional keys.
func TestOnboardBodyKeys(t *testing.T) {
	cases := map[string]struct {
		body string
		want []string
	}{
		"status": {`{"action":"status"}`,
			[]string{"action", "healthy", "rows", "team", "text", "webhook_url"}},
		"onboard": {`{"action":"onboard"}`,
			[]string{"action", "healthy", "rows", "team", "text", "webhook_url"}},
		"claim": {`{"action":"onboard","projects":[{"key":"NEW"}]}`,
			[]string{"action", "claimed", "healthy", "rows", "team", "text", "webhook_url"}},
		"remove": {`{"action":"remove","projects":[{"key":"NEW"}]}`,
			[]string{"action", "healthy", "purged_scans", "rows", "team", "text", "unclaimed", "webhook_url"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.cl.claims = map[string][]config.ProjectScope{testSlug: {{Key: "NEW"}}}
			w := h.onboard(t, c.body)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body %s)", w.Code, w.Body.String())
			}
			dec := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
			var keys []string
			if _, err := dec.Token(); err != nil {
				t.Fatal(err)
			}
			for dec.More() {
				tok, err := dec.Token()
				if err != nil {
					t.Fatal(err)
				}
				keys = append(keys, tok.(string))
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(keys, c.want) {
				t.Errorf("keys = %v, want %v", keys, c.want)
			}
			got := decode(t, w)
			if got["webhook_url"] != "https://maloney.test/webhooks/bitbucket/platform" || got["team"] != testSlug {
				t.Errorf("body = %v", got)
			}
		})
	}
}

// A claim, then a status over the union of teams.yaml and the claim.
func TestOnboardClaimThenStatusCoversTheUnion(t *testing.T) {
	h := newHarness(t)
	w := h.onboard(t, `{"action":"grant-bot","projects":[{"key":"NEW","repos":[" svc "]}],"name":"maloney-intg"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
	}
	got := decode(t, w)
	if claimed, _ := got["claimed"].([]any); len(claimed) != 1 || claimed[0] != "NEW" {
		t.Errorf("claimed = %v", got["claimed"])
	}
	if h.bb.created != 1 {
		t.Errorf("created %d hooks, want 1", h.bb.created)
	}

	w = h.onboard(t, `{"action":"status","prune":false}`)
	rows, _ := decode(t, w)["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("rows = %v, want PLAT and NEW/svc", rows)
	}
	first, _ := rows[0].(map[string]any)
	second, _ := rows[1].(map[string]any)
	if first["target"].(map[string]any)["project"] != "PLAT" ||
		second["target"].(map[string]any)["repo"] != "svc" {
		t.Errorf("rows = %v", rows)
	}
	if _, ok := first["bot_can_write"]; !ok {
		t.Errorf("row keys = %v", first)
	}
}

// A dry-run claim writes no claim.
func TestOnboardDryRunClaimsNothing(t *testing.T) {
	h := newHarness(t)
	w := h.onboard(t, `{"action":"onboard","dry_run":true,"projects":[{"key":"NEW"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
	}
	if len(h.cl.claims) != 0 || h.bb.created != 0 {
		t.Errorf("dry run wrote: claims=%v created=%d", h.cl.claims, h.bb.created)
	}
}

// A 403 from Bitbucket means the caller lacks admin: one failed row, not a
// 502, and nothing is claimed.
func TestOnboardNoAdminIsAFailedRowNotAnError(t *testing.T) {
	h := newHarness(t)
	h.bb.listErr = &bitbucket.StatusError{Status: http.StatusForbidden}
	w := h.onboard(t, `{"action":"onboard","projects":[{"key":"NEW"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", w.Code, w.Body.String())
	}
	if len(h.cl.claims) != 0 {
		t.Errorf("claimed %v without admin", h.cl.claims)
	}
	if decode(t, w)["healthy"] != false {
		t.Error("a failed row reported healthy")
	}
}

// The 409 is the one error body with more than the message: who holds it.
// Another team's teams.yaml is refused the same way as its claim.
func TestOnboardClaimConflictIs409NamingTheHolder(t *testing.T) {
	h := newHarness(t)
	h.cl.conflict = &onboarding.ClaimConflict{Project: "NEW", Repo: "svc", OtherTeam: "payments"}
	w := h.onboard(t, `{"action":"onboard","projects":[{"key":"NEW","repos":["svc"]}]}`)
	assertConflict(t, w, "NEW/svc", "payments")

	h = newHarness(t)
	h.deps.Teams = append(h.deps.Teams, &config.Team{Slug: "web", Bitbucket: config.Bitbucket{BaseURL: testServer},
		Projects: []config.ProjectScope{{Key: "WEB"}}})
	w = h.onboard(t, `{"action":"onboard","projects":[{"key":"WEB"}]}`)
	assertConflict(t, w, "WEB", "web")
	if h.bb.lastToken != "caller-token" || h.bb.created != 0 {
		t.Errorf("hooked a conflicting claim: created %d", h.bb.created)
	}
}

func assertConflict(t *testing.T, w *httptest.ResponseRecorder, target, team string) {
	t.Helper()
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 (body %s)", w.Code, w.Body.String())
	}
	got := decode(t, w)
	if got["error"] != target+" is claimed by team "+team {
		t.Errorf("error = %#v", got["error"])
	}
	conflict, _ := got["conflict"].(map[string]any)
	if conflict["target"] != target || conflict["team"] != team {
		t.Errorf("conflict = %v, want %s held by %s", conflict, target, team)
	}
}

// A store failure the route has no mapping for is a 500 with a fixed phrase:
// the cause goes to the log, never to the caller.
func TestOnboardUnmappedErrorIs500WithoutTheCause(t *testing.T) {
	for _, body := range []string{
		`{"action":"onboard","projects":[{"key":"NEW"}]}`,
		`{"action":"status"}`,
		`{"action":"remove","projects":[{"key":"NEW"}]}`,
	} {
		h := newHarness(t)
		h.cl.listErr = errors.New("disk I/O error")
		w := h.onboard(t, body)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("%s: status = %d, want 500 (body %s)", body, w.Code, w.Body.String())
		}
		if got := decode(t, w)["error"]; got != "Internal Server Error" {
			t.Errorf("error = %#v, want the fixed phrase", got)
		}
	}
	h := newHarness(t)
	h.deps.Bitbucket = func(*config.Team) (Bitbucket, error) { return nil, errors.New("bad url") }
	if w := h.onboard(t, `{}`); w.Code != http.StatusInternalServerError {
		t.Errorf("factory failure: status = %d", w.Code)
	}
}

// A remove gives the claim up and purges the scans.
func TestOnboardRemove(t *testing.T) {
	h := newHarness(t)
	h.cl.claims = map[string][]config.ProjectScope{testSlug: {{Key: "NEW"}}}
	h.bb.hooks = []map[string]any{{"id": float64(4), "name": "maloney",
		"url": "https://maloney.test/webhooks/bitbucket/platform"}}
	w := h.onboard(t, `{"action":"remove","projects":[{"key":"NEW"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
	}
	got := decode(t, w)
	if got["purged_scans"] != float64(3) || len(h.cl.purged) != 1 {
		t.Errorf("body = %v purged = %v", got, h.cl.purged)
	}
	if !strings.Contains(got["text"].(string), "webhook removed: id=4; purged 3 scan(s)") {
		t.Errorf("text = %q", got["text"])
	}
}

// Every line about the request carries team=, and neither secret reaches the
// log or the answer.
func TestOnboardLogsCarryTheTeamAndNoSecret(t *testing.T) {
	h := newHarness(t)
	w := h.onboard(t, `{"action":"grant-bot","projects":[{"key":"NEW"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
	}
	lines := strings.Split(strings.TrimSpace(h.log.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("log = %q", h.log.String())
	}
	for _, l := range lines {
		if !strings.Contains(l, `"team":"platform"`) {
			t.Errorf("line without team=: %s", l)
		}
	}
	for _, s := range []string{testSecret, "caller-token", "bot-token"} {
		if strings.Contains(h.log.String(), s) || strings.Contains(w.Body.String(), s) {
			t.Errorf("%q leaked", s)
		}
	}
}

// The production factory wires the real client: the bot proves reachability
// on its own token, every admin call carries the caller's.
func TestOnboardWithTheRealClient(t *testing.T) {
	var mu sync.Mutex
	auth := map[string]string{}
	bb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth[r.Method+" "+r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/api/1.0/projects/PLAT/webhooks":
			_, _ = io.WriteString(w, `{"values":[{"id":3,"name":"maloney","url":"https://maloney.test/webhooks/bitbucket/platform",`+
				`"active":true,"sslVerificationRequired":true,"configuration":{"secret":"x"},`+
				`"events":["pr:comment:added","pr:declined","pr:deleted","pr:merged"]}],"isLastPage":true}`)
		case "/rest/api/1.0/projects/PLAT/permissions/users":
			_, _ = io.WriteString(w, `{"values":[{"user":{"name":"platform-bot"},"permission":"PROJECT_WRITE"}],"isLastPage":true}`)
		case "/rest/api/1.0/projects/PLAT/repos":
			_, _ = io.WriteString(w, `{"values":[],"isLastPage":true}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(bb.Close)

	h := newHarness(t)
	h.deps.Teams[0].Bitbucket.BaseURL = bb.URL
	h.deps.Bitbucket = BitbucketClients(slog.New(slog.DiscardHandler))
	w := h.onboard(t, `{"action":"status"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
	}
	got := decode(t, w)
	if got["healthy"] != true {
		t.Errorf("body = %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if a := auth["GET /rest/api/1.0/projects/PLAT"]; a != "Bearer bot-token" {
		t.Errorf("bot proof Authorization = %q, want the bot's token", a)
	}
	for _, p := range []string{"/rest/api/1.0/projects/PLAT/webhooks", "/rest/api/1.0/projects/PLAT/permissions/users"} {
		if a := auth["GET "+p]; a != "Bearer caller-token" {
			t.Errorf("%s Authorization = %q, want the caller's token", p, a)
		}
	}

	h = newHarness(t)
	h.deps.Teams[0].Bitbucket.BaseURL = "not a url"
	h.deps.Bitbucket = BitbucketClients(slog.New(slog.DiscardHandler))
	if w := h.onboard(t, `{}`); w.Code != http.StatusInternalServerError {
		t.Errorf("bad base URL: status = %d", w.Code)
	}
}

// One client per team, kept across requests: each holds a connection pool.
func TestBitbucketClientsReusesTheTeamsClient(t *testing.T) {
	factory := BitbucketClients(slog.New(slog.DiscardHandler))
	a, err := factory(testTeam())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := factory(testTeam())
	other := testTeam()
	other.Slug = "web"
	c, _ := factory(other)
	if a.(bitbucketClient).Client != b.(bitbucketClient).Client {
		t.Error("a second request built a second client")
	}
	if a.(bitbucketClient).Client == c.(bitbucketClient).Client {
		t.Error("two teams share one client")
	}
}

var _ Bitbucket = bitbucketClient{}
