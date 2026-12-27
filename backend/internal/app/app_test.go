package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/github"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/store"
)

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

const (
	server = "https://bitbucket.example.invalid"
	// teamKey is a team's own gateway key: it must never reach a log.
	teamKey = "team-gateway-key-LEAKCHECK"
)

// gatewayEnv routes mimo-v2.6-pro through a gateway nobody dials: llm.New
// builds a client without the network.
func gatewayEnv(name string) (string, bool) {
	v, ok := map[string]string{
		"LLMWIRE_LITELLM_BASE_URL": "http://127.0.0.1:1/v1",
		"LLMWIRE_LITELLM_MODELS":   "mimo-v2.6-pro",
	}[name]
	return v, ok
}

func team(slug, model string, projects ...config.ProjectScope) *config.Team {
	return &config.Team{Slug: slug, Projects: projects, ExcludeRepos: config.DefaultExcludeRepos(),
		Forge:         config.Forge{Kind: config.KindBitbucket, BaseURL: server, Token: "bot-token", Username: "bot"},
		WebhookSecret: "secret-" + slug, Model: model, APIKey: teamKey, ReasoningEffort: "high",
		Language: config.EN}
}

func testConfig(t *testing.T, teams ...*config.Team) *config.Config {
	t.Helper()
	return &config.Config{Addr: "127.0.0.1:0", DataDir: t.TempDir(),
		Scan: config.Scan{DayStartHour: 2, MaxCallsPerDay: 3, MaxReposPerDay: 3, MaxChunksPerRepo: 10, ChunkTokens: 1000,
			CloneMaxBytes: 1 << 20, MaxNanoUSDPerDay: 3_000_000_000},
		Teams: teams, Disabled: map[string]string{"old": "bitbucket.url: host required"}}
}

// logBuf is a concurrency-safe log sink.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newApp(t *testing.T, cfg *config.Config, logs *logBuf) *App {
	t.Helper()
	a, err := New(t.Context(), cfg, Options{Lookup: gatewayEnv, Log: slog.New(slog.NewTextHandler(logs, nil)),
		GitBin: gittest.Bin(t), Count: func(s string) int { return len(s) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func call(h http.Handler, method, path string) int {
	r := httptest.NewRequest(method, path, strings.NewReader("{}"))
	r.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// A team whose model client cannot be built (a model the gateway does not
// serve, so the team key cannot be used) is disabled like a teams.yaml
// fault: onboarding and webhook answer 503 for it, the key is never logged.
func TestModelFaultDisablesTeam(t *testing.T) {
	var logs logBuf
	cfg := testConfig(t, team("good", "mimo-v2.6-pro"), team("bad", "glm-5.3-flash"))
	a := newApp(t, cfg, &logs)
	if len(a.Config.Teams) != 1 || a.Config.Teams[0].Slug != "good" {
		t.Errorf("served teams = %v", a.Config.Teams)
	}
	if r := a.Config.Disabled["bad"]; !strings.HasPrefix(r, "model: ") {
		t.Errorf("bad's reason = %q", r)
	}
	if a.Config.Disabled["old"] == "" || len(cfg.Teams) != 2 {
		t.Error("the loaded config was changed, or its disabled teams lost")
	}
	if !strings.Contains(logs.String(), "team_disabled team=bad") || strings.Contains(logs.String(), teamKey) {
		t.Errorf("log = %s", logs.String())
	}
	for path, want := range map[string]int{
		"/webhooks/bad":  http.StatusServiceUnavailable,
		"/onboard/bad":   http.StatusServiceUnavailable,
		"/webhooks/good": http.StatusUnauthorized,
		"/webhooks/none": http.StatusNotFound,
	} {
		if got := call(a.Handler, http.MethodPost, path); got != want {
			t.Errorf("POST %s = %d, want %d", path, got, want)
		}
	}
}

func TestRoutes(t *testing.T) {
	a := newApp(t, testConfig(t, team("good", "mimo-v2.6-pro")), &logBuf{})
	for path, want := range map[string]int{
		"/":           http.StatusOK,
		"/findings":   http.StatusOK,
		"/cost":       http.StatusOK,
		"/operations": http.StatusOK,
		"/icon.svg":   http.StatusOK,
		"/healthz":    http.StatusOK,
		"/readyz":     http.StatusOK,
		"/nope":       http.StatusNotFound,
	} {
		if got := call(a.Handler, http.MethodGet, path); got != want {
			t.Errorf("GET %s = %d, want %d", path, got, want)
		}
	}
	_ = a.DB.Close()
	if got := call(a.Handler, http.MethodGet, "/readyz"); got != http.StatusServiceUnavailable {
		t.Errorf("/readyz with the store closed = %d, want 503", got)
	}
}

// A stored claim that another team's teams.yaml block now holds aborts the
// boot, naming both teams and the target.
func TestClaimOverlapAbortsBoot(t *testing.T) {
	cfg := testConfig(t, team("alpha", "mimo-v2.6-pro"), team("beta", "mimo-v2.6-pro"))
	a := newApp(t, cfg, &logBuf{})
	if _, err := store.NewClaims(a.DB).AddClaims(t.Context(), "alpha", server,
		[]config.ProjectScope{{Key: "PAY", Repos: []string{"api"}}}, "team:alpha"); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()

	cfg.Teams[1].Projects = []config.ProjectScope{{Key: "PAY"}}
	_, err := New(t.Context(), cfg, Options{Lookup: gatewayEnv, GitBin: gittest.Bin(t)})
	var fe *config.TeamsFileError
	if err == nil || !errors.As(err, &fe) || !strings.Contains(err.Error(), "alpha") ||
		!strings.Contains(err.Error(), "beta") || !strings.Contains(err.Error(), "PAY/api") {
		t.Errorf("boot = %v, want a teams file fault naming alpha, beta and PAY/api", err)
	}
}

// A claim left on a team's old Bitbucket server is inert: the boot logs it
// once per team with the count and the old server's host, and does not
// abort although another team's teams.yaml holds the same key on the new
// server.
func TestInertClaimsLoggedAtBoot(t *testing.T) {
	cfg := testConfig(t, team("alpha", "mimo-v2.6-pro"), team("beta", "mimo-v2.6-pro", config.ProjectScope{Key: "PAY"}))
	a := newApp(t, cfg, &logBuf{})
	if _, err := store.NewClaims(a.DB).AddClaims(t.Context(), "alpha", "https://old.example.invalid",
		[]config.ProjectScope{{Key: "PAY"}, {Key: "CORE", Repos: []string{"api"}}}, "team:alpha"); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()

	var logs logBuf
	newApp(t, cfg, &logs)
	got := logs.String()
	if strings.Count(got, "claims_inert") != 1 || !strings.Contains(got, "team=alpha") ||
		!strings.Contains(got, "count=2") || !strings.Contains(got, "host=old.example.invalid") ||
		strings.Contains(got, "https://old") {
		t.Errorf("log = %s", got)
	}
}

// A team disabled for its model still holds its teams.yaml projects: another
// team's claim on them is refused, as the boot check would refuse it at the
// next start. The disabled team itself stays unservable.
func TestModelDisabledTeamStillHolds(t *testing.T) {
	cfg := testConfig(t, team("alpha", "mimo-v2.6-pro"), team("beta", "glm-5.3-flash", config.ProjectScope{Key: "PAY"}))
	cfg.PublicURL = "https://maloney.example.invalid"
	a := newApp(t, cfg, &logBuf{})
	if _, ok := a.Config.Disabled["beta"]; !ok {
		t.Fatal("beta not disabled for its model")
	}
	onboard := func(slug, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/onboard/"+slug, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer secret-"+slug)
		r.Header.Set("X-Forge-Token", "admin-token")
		w := httptest.NewRecorder()
		a.Handler.ServeHTTP(w, r)
		return w
	}
	w := onboard("alpha", `{"action":"onboard","projects":[{"key":"pay"}]}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"team":"beta"`) {
		t.Errorf("claim on beta's PAY = %d %s, want 409 naming beta", w.Code, w.Body.String())
	}
	if w := onboard("beta", `{}`); w.Code != http.StatusServiceUnavailable {
		t.Errorf("beta = %d, want 503", w.Code)
	}
}

// A team disabled for a fault in its block (config.Config.Held) still holds
// the projects the block names: another team's claim on them is refused, so
// repairing the block cannot later abort the boot over that claim.
func TestBlockDisabledTeamStillHolds(t *testing.T) {
	cfg := testConfig(t, team("ops", "mimo-v2.6-pro"))
	cfg.PublicURL = "https://maloney.example.invalid"
	cfg.Disabled["pay"] = "bitbucket.token_env: environment variable PAY_BB_TOKEN is not set"
	cfg.Held = []*config.Team{{Slug: "pay", Projects: []config.ProjectScope{{Key: "PAY"}},
		Forge: config.Forge{Kind: config.KindBitbucket, BaseURL: server}}}
	a := newApp(t, cfg, &logBuf{})
	r := httptest.NewRequest(http.MethodPost, "/onboard/ops", strings.NewReader(`{"action":"onboard","projects":[{"key":"PAY"}]}`))
	r.Header.Set("Authorization", "Bearer secret-ops")
	r.Header.Set("X-Forge-Token", "admin-token")
	w := httptest.NewRecorder()
	a.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"team":"pay"`) {
		t.Errorf("claim on pay's PAY = %d %s, want 409 naming pay", w.Code, w.Body.String())
	}
	if len(cfg.Teams) != 1 {
		t.Errorf("the holders leaked into the loaded teams: %v", cfg.Teams)
	}
}

func TestClientsKeepOnePerTeam(t *testing.T) {
	c := newClients(slog.New(slog.DiscardHandler))
	tm := team("red", "mimo-v2.6-pro")
	a, err := c.get(tm)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := c.get(tm); b != a {
		t.Error("same settings, new client")
	}
	tm.Forge.Token = "t2"
	if b, _ := c.get(tm); b == a {
		t.Error("new token, old client")
	}
	if a, err := c.get(&config.Team{Slug: "x", Forge: config.Forge{BaseURL: "not a url"}}); err == nil || a != nil {
		t.Errorf("bad URL = %v, %v", a, err)
	}
}

func TestClientsByForgeKind(t *testing.T) {
	c := newClients(slog.New(slog.DiscardHandler))
	tm := team("red", "mimo-v2.6-pro")
	for _, kind := range []string{config.KindGitHub, config.KindBitbucket, ""} {
		tm.Forge.Kind = kind
		client, err := c.get(tm)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := client.(*github.Client); ok != (kind == config.KindGitHub) {
			t.Errorf("kind %q: client %T", kind, client)
		}
	}
	tm.Forge.Kind = "other"
	if client, err := c.get(tm); err == nil || client != nil {
		t.Errorf("unknown kind = %v, %v", client, err)
	}
}

// A failed request of either forge's client, the caller's-token copy
// included, reaches onFailure.
func TestClientsReportFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	for _, kind := range []string{config.KindBitbucket, config.KindGitHub} {
		var got []forge.Failure
		c := newClients(slog.New(slog.DiscardHandler))
		c.onFailure = func(_ context.Context, f forge.Failure) { got = append(got, f) }
		tm := team("red", "mimo-v2.6-pro")
		tm.Forge.Kind, tm.Forge.BaseURL = kind, srv.URL
		client, err := c.get(tm)
		if err != nil {
			t.Fatal(err)
		}
		ctx := waittest.Context(t)
		if _, err := client.RepoInfo(ctx, "PRJ", "a"); forge.Status(err) != http.StatusInternalServerError {
			t.Fatalf("%s: RepoInfo = %v, want the 500", kind, err)
		}
		want := forge.Failure{Team: "red", Method: http.MethodGet, Status: http.StatusInternalServerError}
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s: failures = %+v, want one %+v", kind, got, want)
		}
		if _, err := client.WithToken("admin").Hooks(ctx, "PRJ", "a"); err == nil {
			t.Fatalf("%s: Hooks on the admin's token went through", kind)
		}
		if len(got) != 2 {
			t.Errorf("%s: failures = %+v, want the admin's request too", kind, got)
		}
	}
}

// The app writes a failed forge request as a forge_errors row: here the
// project listing's, which belongs to no scan.
func TestForgeErrorRecorded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	tm := team("red", "mimo-v2.6-pro", config.ProjectScope{Key: "PRJ"})
	tm.Forge.BaseURL = srv.URL
	a := newApp(t, testConfig(t, tm), &logBuf{})

	if err := a.Runner.RunDay(waittest.Context(t), tm, "2026-12-14"); err == nil {
		t.Fatal("a day on a failing forge went through")
	}

	var teamSlug, method string
	var scanID *int64
	var status, n int
	if err := a.DB.QueryRowContext(t.Context(), `SELECT team_slug, scan_id, method, status, count(*) OVER () FROM forge_errors`).
		Scan(&teamSlug, &scanID, &method, &status, &n); err != nil {
		t.Fatal(err)
	}
	if teamSlug != "red" || scanID != nil || method != http.MethodGet || status != http.StatusInternalServerError || n != 1 {
		t.Errorf("row = %s %v %s %d of %d, want red's one GET 500 outside a scan", teamSlug, scanID, method, status, n)
	}
}

// Clones a crash left behind are removed at boot; the running scan's stays.
func TestOrphanClonesRemoved(t *testing.T) {
	cfg := testConfig(t, team("alpha", "mimo-v2.6-pro"))
	a := newApp(t, cfg, &logBuf{})
	if _, err := store.InsertScan(t.Context(), a.DB, store.NewScan{TeamSlug: "alpha", Project: "PAY", Repo: "api",
		Branch: "main", CommitID: "c1"}, time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	clones := filepath.Join(cfg.DataDir, ClonesDir)
	for _, d := range []string{"alpha/PAY/api.git", "alpha/PAY/old.git", "beta/X/y.git", "alpha/PAY/api"} {
		if err := os.MkdirAll(filepath.Join(clones, d, "objects"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(clones, "stray"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	newApp(t, cfg, &logBuf{})
	for d, want := range map[string]bool{"alpha/PAY/api.git": true, "alpha/PAY/old.git": false,
		"beta/X/y.git": false, "alpha/PAY/api": false} {
		_, err := os.Stat(filepath.Join(clones, d))
		if got := err == nil; got != want {
			t.Errorf("%s kept = %v, want %v", d, got, want)
		}
	}
}

// Serve runs the server and the runner together; ctx ending stops both and
// Serve returns nil.
func TestServe(t *testing.T) {
	a := newApp(t, testConfig(t, team("good", "mimo-v2.6-pro")), &logBuf{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	ctx, cancel := context.WithCancel(waittest.Context(t))
	done := make(chan error, 1)
	go func() { done <- a.Serve(ctx, httpx.NewServer(addr, a.Handler), nil) }()
	waittest.For(t, "readiness or Serve's exit", func() bool {
		if len(done) > 0 {
			return true
		}
		return httpx.Healthcheck(httpx.LocalURL(addr, "/readyz")) == 0
	})
	if len(done) > 0 {
		t.Fatalf("Serve returned early: %v", <-done)
	}
	cancel()
	if err := waittest.Recv(t, "Serve to return", done); err != nil {
		t.Errorf("Serve = %v", err)
	}
}

// A listener that cannot bind ends Serve with its error, the runner stopped.
func TestServeBindFails(t *testing.T) {
	a := newApp(t, testConfig(t, team("good", "mimo-v2.6-pro")), &logBuf{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if err := a.Serve(waittest.Context(t), httpx.NewServer(ln.Addr().String(), a.Handler), nil); err == nil {
		t.Error("Serve on a taken port = nil")
	}
}
