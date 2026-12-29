package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/waittest"
	"golang.org/x/oauth2"

	"github.com/trick77/maloney/internal/auth"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/github"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/status"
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

func testOptions(t *testing.T, logs *logBuf) Options {
	t.Helper()
	return Options{Lookup: gatewayEnv, Log: slog.New(slog.NewTextHandler(logs, nil)),
		GitBin: gittest.Bin(t), Count: func(s string) int { return len(s) }}
}

func newApp(t *testing.T, cfg *config.Config, logs *logBuf) *App {
	t.Helper()
	return newAppWith(t, cfg, testOptions(t, logs))
}

func newAppWith(t *testing.T, cfg *config.Config, opt Options) *App {
	t.Helper()
	a, err := New(t.Context(), cfg, opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

const (
	// oidcSecret and sessionKey must never reach a log or a body.
	oidcSecret = "oidc-client-secret-LEAKCHECK"                  //nolint:gosec // G101: a made-up value
	sessionKey = "session-key-LEAKCHECK-0123456789abcdef-012345" //nolint:gosec // G101: a made-up value
	oidcUser   = "jan.muster"
)

// fakeProvider is the OIDC provider without a network.
type fakeProvider struct {
	nonce string // of the last AuthCodeURL, echoed by Verify
}

func (f *fakeProvider) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	c := oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: "https://idp.example.invalid/authorize"}}
	raw := c.AuthCodeURL(state, opts...)
	if u, err := url.Parse(raw); err == nil {
		f.nonce = u.Query().Get("nonce")
	}
	return raw
}

func (f *fakeProvider) Exchange(context.Context, string, ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	return &oauth2.Token{AccessToken: "access"}, nil
}

func (f *fakeProvider) Verify(context.Context, *oauth2.Token) (kitauth.Claims, string, error) {
	return kitauth.Claims{Subject: "sub-1", PreferredUsername: oidcUser}, f.nonce, nil
}

// oidcConfig is testConfig behind a sign-in.
func oidcConfig(t *testing.T, teams ...*config.Team) *config.Config {
	t.Helper()
	cfg := testConfig(t, teams...)
	cfg.AuthMode = config.AuthOIDC
	cfg.PublicURL = "https://maloney.example.com"
	cfg.OIDCIssuer, cfg.OIDCClientID, cfg.OIDCClientSecret = "https://idp.example.invalid", "maloney", oidcSecret
	cfg.SessionKey = []byte(sessionKey)
	return cfg
}

func newOIDCApp(t *testing.T, logs *logBuf) *App {
	t.Helper()
	opt := testOptions(t, logs)
	opt.OIDC = &fakeProvider{}
	return newAppWith(t, oidcConfig(t, team("good", "mimo-v2.6-pro")), opt)
}

// callWith is call with cookies, passed by hand: they are Secure, a jar would
// withhold them from an http URL.
func callWith(h http.Handler, method, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader("{}"))
	r.RemoteAddr = "127.0.0.1:1234"
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// signIn runs login and callback through the app and returns the session.
func signIn(t *testing.T, h http.Handler) *http.Cookie {
	t.Helper()
	login := callWith(h, http.MethodGet, auth.PathLogin)
	loc, err := url.Parse(login.Header().Get("Location"))
	if err != nil || login.Code != http.StatusFound || loc.Host != "idp.example.invalid" {
		t.Fatalf("login = %d to %v (%v), want 302 to the provider", login.Code, loc, err)
	}
	q := url.Values{"state": {loc.Query().Get("state")}, "code": {"x"}}
	w := callWith(h, http.MethodGet, config.OIDCCallbackPath+"?"+q.Encode(), login.Result().Cookies()...)
	session := cookieNamed(w, auth.SessionCookie)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/" || session == nil || session.Value == "" {
		t.Fatalf("callback = %d to %q, session %v, want 302 to / with a session", w.Code, w.Header().Get("Location"), session)
	}
	return session
}

var tabPaths = []string{"/", "/findings", "/cost", "/operations"}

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
		"/":           http.StatusForbidden,
		"/findings":   http.StatusForbidden,
		"/cost":       http.StatusForbidden,
		"/operations": http.StatusForbidden,
		"/icon.svg":   http.StatusOK,
		"/healthz":    http.StatusOK,
		"/readyz":     http.StatusOK,
		"/nope":       http.StatusNotFound,
		// No sign-in in mode none.
		"/auth/login":    http.StatusNotFound,
		"/auth/callback": http.StatusNotFound,
		"/auth/logout":   http.StatusNotFound,
	} {
		if got := call(a.Handler, http.MethodGet, path); got != want {
			t.Errorf("GET %s = %d, want %d", path, got, want)
		}
	}
	if got := call(a.Handler, http.MethodPost, auth.PathLogout); got != http.StatusNotFound {
		t.Errorf("POST %s = %d, want 404", auth.PathLogout, got)
	}
	for _, path := range tabPaths {
		w := callWith(a.Handler, http.MethodGet, path)
		if got := w.Header().Get("Content-Security-Policy"); got != status.CSP {
			t.Errorf("GET %s: CSP = %q, want status.CSP", path, got)
		}
		if !strings.Contains(w.Body.String(), config.EnvAuthMode+"="+config.AuthOIDC) {
			t.Errorf("GET %s does not name the setting: %s", path, w.Body)
		}
		// The team served and the disabled one.
		for _, not := range []string{"<form", "good", ">old<", "mimo-v2.6-pro", "<section"} {
			if strings.Contains(w.Body.String(), not) {
				t.Errorf("GET %s shows %q without sign-in", path, not)
			}
		}
	}
	_ = a.DB.Close()
	if got := call(a.Handler, http.MethodGet, "/readyz"); got != http.StatusServiceUnavailable {
		t.Errorf("/readyz with the store closed = %d, want 503", got)
	}
}

// Without a valid session every tab redirects to the login and shows
// nothing of the page.
func TestOIDCRefusesWithoutSession(t *testing.T) {
	a := newOIDCApp(t, &logBuf{})
	tampered := *signIn(t, a.Handler)
	first := "A"
	if strings.HasPrefix(tampered.Value, first) {
		first = "B"
	}
	tampered.Value = first + tampered.Value[1:]
	for name, cookies := range map[string][]*http.Cookie{"no cookie": nil, "tampered": {&tampered}} {
		for _, path := range tabPaths {
			w := callWith(a.Handler, http.MethodGet, path, cookies...)
			if w.Code != http.StatusFound || w.Header().Get("Location") != auth.PathLogin {
				t.Errorf("%s: GET %s = %d to %q, want 302 to the login", name, path, w.Code, w.Header().Get("Location"))
			}
			for _, part := range []string{"maloney", "wordmark", `class="tabs"`, "<main"} {
				if strings.Contains(w.Body.String(), part) {
					t.Errorf("%s: GET %s shows %q: %s", name, path, part, w.Body)
				}
			}
		}
	}
}

// The sign-in guards the tabs only: everything else answers as without it.
func TestOIDCLeavesTheRestAlone(t *testing.T) {
	cfg := testConfig(t, team("good", "mimo-v2.6-pro"))
	cfg.PublicURL = "https://maloney.example.com"
	open, guarded := newApp(t, cfg, &logBuf{}).Handler, newOIDCApp(t, &logBuf{}).Handler
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/icon.svg", http.StatusOK},
		{http.MethodGet, "/fonts/SansWebVariable-TextRegular.woff2", http.StatusOK},
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodGet, "/readyz", http.StatusOK},
		{http.MethodPost, "/onboard/good", http.StatusUnauthorized},
		{http.MethodPost, "/onboard/old", http.StatusServiceUnavailable},
		{http.MethodPost, "/onboard/none", http.StatusNotFound},
		{http.MethodPost, "/webhooks/good", http.StatusUnauthorized},
		{http.MethodPost, "/webhooks/old", http.StatusServiceUnavailable},
		{http.MethodPost, "/webhooks/none", http.StatusNotFound},
	} {
		none, oidc := callWith(open, tc.method, tc.path), callWith(guarded, tc.method, tc.path)
		if none.Code != tc.want || oidc.Code != tc.want {
			t.Errorf("%s %s = %d in mode none, %d in mode oidc, want %d", tc.method, tc.path, none.Code, oidc.Code, tc.want)
		}
	}
}

func TestOIDCSignIn(t *testing.T) {
	a := newOIDCApp(t, &logBuf{})
	session := signIn(t, a.Handler)
	for _, path := range tabPaths {
		w := callWith(a.Handler, http.MethodGet, path, session)
		if w.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, w.Code)
		}
		if got := w.Header().Get("Content-Security-Policy"); got != status.CSPSignOut {
			t.Errorf("GET %s: CSP = %q, want status.CSPSignOut", path, got)
		}
		for _, part := range []string{oidcUser, `action="` + auth.PathLogout + `"`, "Sign out"} {
			if !strings.Contains(w.Body.String(), part) {
				t.Errorf("GET %s does not show %q", path, part)
			}
		}
	}
}

func TestOIDCCallbackFails(t *testing.T) {
	a := newOIDCApp(t, &logBuf{})
	login := callWith(a.Handler, http.MethodGet, auth.PathLogin)
	w := callWith(a.Handler, http.MethodGet, config.OIDCCallbackPath+"?state=forged&code=x", login.Result().Cookies()...)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `href="`+auth.PathLogin+`"`) {
		t.Errorf("callback = %d %s, want a 400 page linking to the login", w.Code, w.Body)
	}
	if c := cookieNamed(w, auth.SessionCookie); c != nil {
		t.Errorf("session cookie set: %v", c)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := w.Header().Get("Content-Security-Policy"); got != status.NoticeCSP {
		t.Errorf("CSP = %q, want status.NoticeCSP", got)
	}
}

func TestOIDCLogout(t *testing.T) {
	a := newOIDCApp(t, &logBuf{})
	session := signIn(t, a.Handler)
	if got := callWith(a.Handler, http.MethodGet, auth.PathLogout, session).Code; got != http.StatusMethodNotAllowed {
		t.Errorf("GET %s = %d, want 405", auth.PathLogout, got)
	}
	w := callWith(a.Handler, http.MethodPost, auth.PathLogout, session)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Signed out") ||
		!strings.Contains(w.Body.String(), `href="`+auth.PathLogin+`"`) {
		t.Errorf("logout = %d %s, want the signed-out page", w.Code, w.Body)
	}
	if c := cookieNamed(w, auth.SessionCookie); c == nil || c.MaxAge >= 0 || c.Value != "" {
		t.Errorf("session cookie = %v, want it cleared", c)
	}
	if w := callWith(a.Handler, http.MethodGet, "/"); w.Code != http.StatusFound || w.Header().Get("Location") != auth.PathLogin {
		t.Errorf("GET / after logout = %d to %q, want 302 to the login", w.Code, w.Header().Get("Location"))
	}
}

func TestOIDCLogoutCrossOrigin(t *testing.T) {
	a := newOIDCApp(t, &logBuf{})
	r := httptest.NewRequest(http.MethodPost, auth.PathLogout, nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	a.Handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Errorf("logout = %d, cookies %v, want 403 and none", w.Code, w.Result().Cookies())
	}
}

// An issuer that ends in a slash, as Auth0's does, is discovered, and the
// requests after discovery have a timeout.
func TestOIDCDiscovery(t *testing.T) {
	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "authorize",
			"token_endpoint": issuer + "token", "jwks_uri": issuer + "keys"})
	}))
	defer idp.Close()
	issuer = idp.URL + "/"
	cfg := oidcConfig(t)
	cfg.OIDCIssuer = issuer

	signIn, err := newSignIn(waittest.Context(t), cfg, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if signIn.Client == nil || signIn.Client.Timeout != OIDCRequestTimeout {
		t.Errorf("client = %v, want one with a timeout of %v", signIn.Client, OIDCRequestTimeout)
	}
}

// A provider that cannot be reached aborts the boot, naming the variable.
func TestOIDCUnreachableIssuerAbortsBoot(t *testing.T) {
	cfg := oidcConfig(t, team("good", "mimo-v2.6-pro"))
	cfg.OIDCIssuer = "https://127.0.0.1:1"
	a, err := New(waittest.Context(t), cfg, testOptions(t, &logBuf{}))
	if err == nil {
		_ = a.Close()
		t.Fatal("the app was built without its provider")
	}
	if !strings.Contains(err.Error(), config.EnvOIDCIssuer) || errors.Unwrap(err) == nil {
		t.Errorf("error = %v, want %s and the cause", err, config.EnvOIDCIssuer)
	}
	if strings.Contains(err.Error(), oidcSecret) || strings.Contains(err.Error(), sessionKey) {
		t.Errorf("error shows a secret: %v", err)
	}
}

// Neither the client secret nor the session key shows in the log or in any
// answer.
func TestOIDCSecretsStayInside(t *testing.T) {
	var logs logBuf
	a := newOIDCApp(t, &logs)
	session := signIn(t, a.Handler)
	seen := map[string]string{}
	for _, path := range append([]string{"/readyz", config.OIDCCallbackPath + "?state=forged&code=x"}, tabPaths...) {
		seen["GET "+path] = callWith(a.Handler, http.MethodGet, path, session).Body.String()
	}
	seen["POST logout"] = callWith(a.Handler, http.MethodPost, auth.PathLogout, session).Body.String()
	seen["log"] = logs.String()
	if !strings.Contains(seen["log"], "oidc_callback_failed") {
		t.Errorf("the failed callback is not in the log: %s", seen["log"])
	}
	for where, text := range seen {
		if text == "" {
			t.Errorf("%s is empty: nothing was checked", where)
		}
		for _, secret := range []string{oidcSecret, sessionKey} {
			if strings.Contains(text, secret) {
				t.Errorf("%s shows %q: %s", where, secret, text)
			}
		}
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
