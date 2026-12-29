package auth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"golang.org/x/oauth2"

	"github.com/trick77/maloney/internal/config"
)

const (
	providerURL = "https://idp.example/authorize"
	testCode    = "code-4711"
	accessToken = "access-token-0815"                //nolint:gosec // G101: a made-up value the log must not contain
	testToken   = "admin-token-0123456789abcdefghij" //nolint:gosec // G101: a made-up value

	secretPage = "the guarded page"
)

// fakeBackend is the provider without a network.
type fakeBackend struct {
	claims      kitauth.Claims
	nonce       string // of the last AuthCodeURL, echoed by Verify
	exchangeErr error
	verifyErr   error
	gotCode     string
	gotClient   any // under oauth2.HTTPClient in Exchange's context
}

func (f *fakeBackend) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	c := oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: providerURL}}
	raw := c.AuthCodeURL(state, opts...)
	if u, err := url.Parse(raw); err == nil {
		f.nonce = u.Query().Get("nonce")
	}
	return raw
}

func (f *fakeBackend) Exchange(ctx context.Context, code string, _ ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	f.gotCode, f.gotClient = code, ctx.Value(oauth2.HTTPClient)
	if f.exchangeErr != nil {
		return nil, f.exchangeErr
	}
	return &oauth2.Token{AccessToken: accessToken}, nil
}

func (f *fakeBackend) Verify(context.Context, *oauth2.Token) (kitauth.Claims, string, error) {
	return f.claims, f.nonce, f.verifyErr
}

// harness is the mounted login with a guarded page at every other path;
// user is the user that page saw last, called whether it ran.
type harness struct {
	http.Handler
	backend *fakeBackend
	log     *bytes.Buffer
	user    string
	called  bool
}

// newHarness is the login on opt, its token testToken unless set, a provider
// beside it.
func newHarness(t *testing.T, opt Options) *harness {
	t.Helper()
	h := &harness{backend: &fakeBackend{claims: kitauth.Claims{Subject: "sub-1", PreferredUsername: "jan"}}, log: &bytes.Buffer{}}
	cfg := OIDCConfig("https://idp.example", "maloney", "s3cret", "https://maloney.example/auth/callback")
	if opt.Provider == nil {
		opt.Provider = new(Provider)
		opt.Provider.Store(kitauth.NewOIDCWithBackend(h.backend, cfg))
	}
	if opt.AdminToken == "" {
		opt.AdminToken = testToken
	}
	opt.Log = slog.New(slog.NewTextHandler(h.log, nil))
	a, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.Mount(mux)
	mux.Handle("GET /", a.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.called, h.user = true, Username(r)
		_, _ = io.WriteString(w, secretPage)
	})))
	h.Handler = mux
	return h
}

// do serves r. The cookies are passed by hand: they are Secure, a jar would
// withhold them from an http URL.
func do(h http.Handler, r *http.Request, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func get(target string) *http.Request { return httptest.NewRequest(http.MethodGet, target, nil) }

// postToken is the login form's post.
func postToken(token string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, PathLogin, strings.NewReader(url.Values{"token": {token}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func setCookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func assertNoStore(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func assertRedirect(t *testing.T, w *httptest.ResponseRecorder, to string) {
	t.Helper()
	assertNoStore(t, w)
	if got := w.Header().Get("Location"); w.Code != http.StatusSeeOther || got != to {
		t.Fatalf("got %d to %q, want 303 to %q", w.Code, got, to)
	}
}

// assertLoginPage holds w to the login page with code and message.
func assertLoginPage(t *testing.T, w *httptest.ResponseRecorder, code int, message string) {
	t.Helper()
	assertNoStore(t, w)
	if w.Code != code || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), `action="/login"`) ||
		!strings.Contains(w.Body.String(), message) {
		t.Errorf("got %d, want the login page with %d and %q: %s", w.Code, code, message, w.Body)
	}
	if c := setCookie(w, SessionCookie); c != nil {
		t.Errorf("session cookie set: %v", c)
	}
}

// start runs the provider flow's first half and returns the state and the
// cookies set.
func (h *harness) start(t *testing.T) (string, []*http.Cookie) {
	t.Helper()
	w := do(h, get(PathOIDC))
	assertNoStore(t, w)
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusFound || !strings.HasPrefix(loc.String(), providerURL+"?") {
		t.Fatalf("the start answered %d to %q, want 302 to the provider", w.Code, loc)
	}
	for _, name := range []string{"maloney_oidc_state", "maloney_oidc_nonce", "maloney_oidc_pkce"} {
		if c := setCookie(w, name); c == nil || c.Value == "" || !c.Secure || !c.HttpOnly {
			t.Errorf("cookie %s = %v, want it set, Secure and HttpOnly", name, c)
		}
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatal("no state on the provider URL")
	}
	return state, w.Result().Cookies()
}

func callbackURL(q url.Values) string { return config.OIDCCallbackPath + "?" + q.Encode() }

// oidcLogin runs the provider's whole flow and returns the session cookie.
func (h *harness) oidcLogin(t *testing.T) *http.Cookie {
	t.Helper()
	state, cookies := h.start(t)
	w := do(h, get(callbackURL(url.Values{"code": {testCode}, "state": {state}})), cookies...)
	assertRedirect(t, w, "/")
	if h.backend.gotCode != testCode {
		t.Errorf("exchanged code %q, want %q", h.backend.gotCode, testCode)
	}
	session := setCookie(w, SessionCookie)
	if session == nil {
		t.Fatal("no session cookie")
	}
	return session
}

// tokenLogin posts the admin token and returns the session cookie.
func (h *harness) tokenLogin(t *testing.T) *http.Cookie {
	t.Helper()
	w := do(h, postToken(testToken))
	assertRedirect(t, w, "/")
	session := setCookie(w, SessionCookie)
	if session == nil {
		t.Fatal("no session cookie")
	}
	return session
}

func (h *harness) assertRefused(t *testing.T, cookies ...*http.Cookie) {
	t.Helper()
	h.called = false
	w := do(h, get("/"), cookies...)
	assertRedirect(t, w, PathLogin)
	if h.called || strings.Contains(w.Body.String(), secretPage) {
		t.Error("the guarded page was served without a session")
	}
}

func (h *harness) assertServed(t *testing.T, user string, session *http.Cookie) {
	t.Helper()
	h.called = false
	w := do(h, get("/"), session)
	if !h.called || w.Code != http.StatusOK || w.Body.String() != secretPage || h.user != user {
		t.Errorf("guarded page: %d %q for user %q, want 200 for %s", w.Code, w.Body, h.user, user)
	}
}

func TestLogin_oidc(t *testing.T) {
	for name, claims := range map[string]kitauth.Claims{
		"without groups": {Subject: "sub-1", PreferredUsername: "jan"},
		"with groups":    {Subject: "sub-1", PreferredUsername: "jan", Groups: []string{"dev"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, Options{})
			h.backend.claims = claims
			session := h.oidcLogin(t)
			if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteLaxMode || session.Path != "/" {
				t.Errorf("session cookie = %v, want HttpOnly, Secure, SameSite=Lax, Path=/", session)
			}
			h.assertServed(t, "jan", session)
			if !strings.Contains(h.log.String(), "msg=login method=oidc user=jan") {
				t.Errorf("log = %s, want the login", h.log)
			}
		})
	}
}

// Groups nobody asked for must not push the cookie over the browsers' limit.
func TestLogin_manyGroups(t *testing.T) {
	h := newHarness(t, Options{})
	for i := range 16 {
		h.backend.claims.Groups = append(h.backend.claims.Groups, strings.Repeat(string(rune('a'+i)), 190))
	}
	session := h.oidcLogin(t)
	if n := len(session.Name) + len(session.Value); n >= 4096 {
		t.Errorf("session cookie of %d bytes, want under 4096", n)
	}
	h.assertServed(t, "jan", session)
}

func TestLogin_token(t *testing.T) {
	h := newHarness(t, Options{})
	session := h.tokenLogin(t)
	if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteLaxMode || session.Path != "/" {
		t.Errorf("session cookie = %v, want HttpOnly, Secure, SameSite=Lax, Path=/", session)
	}
	h.assertServed(t, AdminTokenUser, session)
	if log := h.log.String(); !strings.Contains(log, "msg=login method=admin_token ip=192.0.2.1") || strings.Contains(log, testToken) {
		t.Errorf("log = %s, want the login without the token", log)
	}
}

// A wrong token gets the form again, with nothing of what was sent, and one
// answer whatever was wrong with it.
func TestLogin_wrongToken(t *testing.T) {
	var bodies []string
	for _, token := range []string{"hunter2-WRONG", testToken[:31], testToken + "x", ""} {
		h := newHarness(t, Options{})
		w := do(h, postToken(token))
		assertLoginPage(t, w, http.StatusUnauthorized, "Login failed.")
		if token != "" && (strings.Contains(w.Body.String(), token) || strings.Contains(h.log.String(), token)) {
			t.Errorf("%q shows on the page or in the log", token)
		}
		if !strings.Contains(h.log.String(), "level=WARN msg=login_failed method=admin_token ip=192.0.2.1") {
			t.Errorf("log = %s, want the failed login", h.log)
		}
		bodies = append(bodies, w.Body.String())
	}
	if len(slices.Compact(bodies)) != 1 {
		t.Error("the pages differ by what was wrong with the token")
	}
}

// The longest token config accepts logs in with every byte encoded as %XX;
// a larger form, or one that does not parse, is refused.
func TestLogin_formLimits(t *testing.T) {
	longest := strings.Repeat("/", config.MaxAdminTokenBytes)
	h := newHarness(t, Options{AdminToken: longest})
	assertRedirect(t, do(h, postToken(longest)), "/")

	assertLoginPage(t, do(h, postToken(strings.Repeat("x", maxFormBytes))), http.StatusRequestEntityTooLarge,
		"The form is too large.")

	r := httptest.NewRequest(http.MethodPost, PathLogin, strings.NewReader("token=%zz"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	assertLoginPage(t, do(h, r), http.StatusBadRequest, "The form could not be read.")
}

// The token counts in the form's body only: a URL ends up in logs.
func TestLogin_tokenInURL(t *testing.T) {
	h := newHarness(t, Options{})
	r := httptest.NewRequest(http.MethodPost, PathLogin+"?token="+testToken, nil)
	assertLoginPage(t, do(h, r), http.StatusUnauthorized, "Login failed.")
}

// The form is there without a session; with one the browser goes on.
func TestForm(t *testing.T) {
	h := newHarness(t, Options{})
	assertLoginPage(t, do(h, get(PathLogin)), http.StatusOK, `href="`+PathOIDC+`"`)
	assertRedirect(t, do(h, get(PathLogin), h.tokenLogin(t)), "/")
}

// Without a provider the login has no button and its routes do not exist; a
// provider found later shows without a restart.
func TestProvider_foundLater(t *testing.T) {
	p := new(Provider)
	h := newHarness(t, Options{Provider: p})
	w := do(h, get(PathLogin))
	assertLoginPage(t, w, http.StatusOK, "")
	if strings.Contains(w.Body.String(), PathOIDC) {
		t.Error("a button without a provider")
	}
	for _, path := range []string{PathOIDC, config.OIDCCallbackPath + "?code=x&state=y"} {
		if w := do(h, get(path)); w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d without a provider, want 404", path, w.Code)
		}
	}
	h.assertServed(t, AdminTokenUser, h.tokenLogin(t))

	p.Store(kitauth.NewOIDCWithBackend(h.backend, OIDCConfig("i", "c", "s", "r")))
	assertLoginPage(t, do(h, get(PathLogin)), http.StatusOK, `href="`+PathOIDC+`"`)
	h.assertServed(t, "jan", h.oidcLogin(t))
}

func TestCallback_client(t *testing.T) {
	h := newHarness(t, Options{})
	h.oidcLogin(t)
	if h.backend.gotClient != nil {
		t.Errorf("exchange ran with client %v, want none", h.backend.gotClient)
	}
	client := &http.Client{}
	h = newHarness(t, Options{Client: client})
	h.oidcLogin(t)
	if h.backend.gotClient != client {
		t.Errorf("exchange ran with client %v, want Options.Client", h.backend.gotClient)
	}
}

func TestSession_endsAfterTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, Options{})
		session := h.tokenLogin(t)
		if want := time.Now().Add(24 * time.Hour); !session.Expires.Equal(want) {
			t.Errorf("session cookie expires %v, want %v", session.Expires, want)
		}

		time.Sleep(SessionTTL - time.Second) // the bubble's clock
		h.assertServed(t, AdminTokenUser, session)

		time.Sleep(time.Second)
		h.assertRefused(t, session)
	})
}

func TestRequire_refuses(t *testing.T) {
	h := newHarness(t, Options{})
	session := h.tokenLogin(t)

	t.Run("no cookie", func(t *testing.T) { h.assertRefused(t) })
	t.Run("tampered", func(t *testing.T) {
		first := "A"
		if strings.HasPrefix(session.Value, first) {
			first = "B"
		}
		tampered := *session
		tampered.Value = first + session.Value[1:]
		h.assertRefused(t, &tampered)
	})
	t.Run("after a new admin token", func(t *testing.T) {
		newHarness(t, Options{AdminToken: "another-" + testToken}).assertRefused(t, session)
	})
}

// A browser refused a page comes back to it after the login; its other
// requests leave the page alone, and a forged cookie leads nowhere else.
func TestNext(t *testing.T) {
	h := newHarness(t, Options{})
	const asked = "/findings?team=a;b&state=open"
	ask := func(path string, header ...string) *http.Cookie {
		r := get(path)
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := do(h, r)
		assertRedirect(t, w, PathLogin)
		return setCookie(w, nextCookie)
	}
	next := ask(asked, "Sec-Fetch-Mode", "navigate")
	if next == nil || !next.HttpOnly || !next.Secure || next.SameSite != http.SameSiteLaxMode || next.MaxAge != 600 {
		t.Fatalf("next cookie = %v, want it HttpOnly, Secure, SameSite=Lax, for 10 minutes", next)
	}
	if ask(asked, "Accept", "text/html,*/*") == nil {
		t.Error("no next cookie for a browser without Sec-Fetch-Mode")
	}
	for _, header := range [][]string{{"Sec-Fetch-Mode", "no-cors", "Accept", "text/html"}, {"Accept", "image/*"}, nil} {
		if c := ask("/icon.png", header...); c != nil {
			t.Errorf("a request with %v set the next cookie: %v", header, c)
		}
	}

	// A wrong token in between keeps the page.
	if c := setCookie(do(h, postToken("wrong"), next), nextCookie); c != nil {
		t.Errorf("a failed login touched the next cookie: %v", c)
	}
	state, cookies := h.start(t)
	callback := get(callbackURL(url.Values{"code": {testCode}, "state": {state}}))
	for name, w := range map[string]*httptest.ResponseRecorder{
		"token":   do(h, postToken(testToken), next),
		"oidc":    do(h, callback, append(cookies, next)...),
		"session": do(h, get(PathLogin), h.tokenLogin(t), next),
	} {
		t.Run(name, func(t *testing.T) {
			assertRedirect(t, w, asked)
			if c := setCookie(w, nextCookie); c == nil || c.MaxAge >= 0 {
				t.Errorf("next cookie = %v, want it cleared", c)
			}
		})
	}

	for _, forged := range []string{url.QueryEscape("//evil.example"), "%zz"} {
		assertRedirect(t, do(h, postToken(testToken), &http.Cookie{Name: nextCookie, Value: forged}), "/")
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/findings?team=a":       "/findings?team=a",
		"":                       "/",
		"findings":               "/",
		"//evil.example":         "/",
		"/\\evil.example":        "/",
		"https://evil.example/x": "/",
		"/\t/evil.example":       "/",
		"/\n/evil.example":       "/",
		"/%zz":                   "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCallback_fails(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(b *fakeBackend)
		query   func(state string) url.Values
		logged  string
	}{
		"wrong state": {
			query:  func(string) url.Values { return url.Values{"code": {testCode}, "state": {"forged-state"}} },
			logged: kitauth.ErrInvalidState.Error(),
		},
		"provider error": {
			query:  func(state string) url.Values { return url.Values{"error": {"access_denied"}, "state": {state}} },
			logged: "access_denied",
		},
		"exchange": {
			prepare: func(b *fakeBackend) { b.exchangeErr = errors.New("token endpoint down") },
			logged:  "token endpoint down",
		},
		"verify": {
			prepare: func(b *fakeBackend) { b.verifyErr = errors.New("bad signature") },
			logged:  "bad signature",
		},
		"nonce": {
			prepare: func(b *fakeBackend) { b.nonce = "of another login" },
			logged:  kitauth.ErrInvalidNonce.Error(),
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, Options{})
			state, cookies := h.start(t)
			if tc.prepare != nil {
				tc.prepare(h.backend)
			}
			query := url.Values{"code": {testCode}, "state": {state}}
			if tc.query != nil {
				query = tc.query(state)
			}

			w := do(h, get(callbackURL(query)), cookies...)

			assertLoginPage(t, w, http.StatusUnauthorized, "Login did not complete.")
			// Answered under /auth/: the page's files are one level up.
			if !strings.Contains(w.Body.String(), `href="../icon.svg`) {
				t.Error("the page's icon is not at ../")
			}
			log := h.log.String()
			if !strings.Contains(log, "level=WARN msg=oidc_callback_failed") || !strings.Contains(log, tc.logged) {
				t.Errorf("log = %q, want oidc_callback_failed with %q", log, tc.logged)
			}
			for _, secret := range []string{testCode, state, "forged-state", accessToken} {
				if strings.Contains(log, secret) {
					t.Errorf("log contains %q: %s", secret, log)
				}
			}
		})
	}
}

func TestLogout(t *testing.T) {
	h := newHarness(t, Options{})
	w := do(h, httptest.NewRequest(http.MethodPost, PathLogout, nil), h.tokenLogin(t))
	assertRedirect(t, w, PathLogin)
	if c := setCookie(w, SessionCookie); c == nil || c.MaxAge >= 0 || c.Value != "" {
		t.Errorf("session cookie = %v, want it cleared", c)
	}
}

// A post from another site neither logs out nor logs in.
func TestPosts_origin(t *testing.T) {
	for name, tc := range map[string]struct {
		header, value string
		refused       bool
	}{
		"cross-site":     {"Sec-Fetch-Site", "cross-site", true},
		"same-site":      {"Sec-Fetch-Site", "same-site", true},
		"foreign origin": {"Origin", "https://evil.example", true},
		"same-origin":    {"Sec-Fetch-Site", "same-origin", false},
		"own origin":     {"Origin", "https://maloney.example", false},
	} {
		for _, path := range []string{PathLogin, PathLogout} {
			t.Run(name+path, func(t *testing.T) {
				h := newHarness(t, Options{})
				r := httptest.NewRequest(http.MethodPost, "https://maloney.example"+path, strings.NewReader("token="+testToken))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set(tc.header, tc.value)
				w := do(h, r)
				assertNoStore(t, w)
				if tc.refused {
					if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
						t.Errorf("got %d, cookies %v, want 403 and none", w.Code, w.Result().Cookies())
					}
					return
				}
				if c := setCookie(w, SessionCookie); w.Code != http.StatusSeeOther || c == nil || (c.MaxAge < 0) != (path == PathLogout) {
					t.Errorf("got %d, session cookie %v, want 303 and it set or cleared", w.Code, c)
				}
			})
		}
	}
}

func TestUsername_noSession(t *testing.T) {
	if got := Username(get("/")); got != "" {
		t.Errorf("Username = %q, want none", got)
	}
}

// Without a token there is no login to build: its session key would be one
// anybody can derive.
func TestNew_noToken(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("an empty admin token was accepted")
	}
}

func TestOIDCConfig_scopes(t *testing.T) {
	cfg := OIDCConfig("i", "c", "s", "r")
	if want := []string{"openid", "profile", "email"}; !slices.Equal(cfg.Scopes, want) {
		t.Errorf("Scopes = %v, want %v", cfg.Scopes, want)
	}
	if cfg.Group != "" {
		t.Errorf("Group = %q, want none", cfg.Group)
	}
}
