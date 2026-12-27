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
)

const (
	providerURL = "https://idp.example/authorize"
	testCode    = "code-4711"
	accessToken = "access-token-0815" //nolint:gosec // G101: a made-up value the log must not contain

	failedPage    = "sign-in failed"
	signedOutPage = "signed out"
	secretPage    = "the guarded page"
)

var testKey = bytes.Repeat([]byte("k"), 32)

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

type harness struct {
	Deps
	backend *fakeBackend
	log     *bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	sessions, err := NewSessions(testKey)
	if err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{claims: kitauth.Claims{Subject: "sub-1", PreferredUsername: "jan"}}
	log := &bytes.Buffer{}
	cfg := OIDCConfig("https://idp.example", "maloney", "s3cret", "https://maloney.example/auth/callback")
	return &harness{
		Deps: Deps{
			Sessions:  sessions,
			Flow:      kitauth.NewOIDCWithBackend(backend, cfg),
			Failed:    page(http.StatusForbidden, failedPage),
			SignedOut: page(http.StatusOK, signedOutPage),
			Log:       slog.New(slog.NewTextHandler(log, nil)),
		},
		backend: backend,
		log:     log,
	}
}

func page(status int, text string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	})
}

// do serves one request. The cookies are passed by hand: they are Secure, a
// jar would withhold them from an http URL.
func do(h http.Handler, method, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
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
	if got := w.Header().Get("Location"); w.Code != http.StatusFound || got != to {
		t.Fatalf("got %d to %q, want 302 to %q", w.Code, got, to)
	}
}

// login runs the first half and returns the state and the cookies set.
func (h *harness) login(t *testing.T) (string, []*http.Cookie) {
	t.Helper()
	w := do(h.Login(), http.MethodGet, PathLogin)
	assertNoStore(t, w)
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusFound || !strings.HasPrefix(loc.String(), providerURL+"?") {
		t.Fatalf("login answered %d to %q, want 302 to the provider", w.Code, loc)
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

func callbackURL(q url.Values) string { return "/auth/callback?" + q.Encode() }

// signIn runs the whole flow and returns the session cookie.
func (h *harness) signIn(t *testing.T) *http.Cookie {
	t.Helper()
	state, cookies := h.login(t)
	w := do(h.Callback(), http.MethodGet, callbackURL(url.Values{"code": {testCode}, "state": {state}}), cookies...)
	assertRedirect(t, w, "/")
	assertNoStore(t, w)
	if h.backend.gotCode != testCode {
		t.Errorf("exchanged code %q, want %q", h.backend.gotCode, testCode)
	}
	session := setCookie(w, SessionCookie)
	if session == nil {
		t.Fatal("no session cookie")
	}
	return session
}

// guarded is a page behind Require; user is what it saw, called whether it ran.
func (h *harness) guarded() (page http.Handler, user *string, called *bool) {
	user, called = new(string), new(bool)
	return h.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*called, *user = true, Username(r)
		_, _ = io.WriteString(w, secretPage)
	})), user, called
}

func (h *harness) assertRefused(t *testing.T, cookies ...*http.Cookie) {
	t.Helper()
	guarded, _, called := h.guarded()
	w := do(guarded, http.MethodGet, "/", cookies...)
	assertRedirect(t, w, PathLogin)
	assertNoStore(t, w)
	if *called || strings.Contains(w.Body.String(), secretPage) {
		t.Error("the guarded page was served without a session")
	}
}

func TestSignIn(t *testing.T) {
	for name, claims := range map[string]kitauth.Claims{
		"without groups": {Subject: "sub-1", PreferredUsername: "jan"},
		"with groups":    {Subject: "sub-1", PreferredUsername: "jan", Groups: []string{"dev"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.backend.claims = claims
			session := h.signIn(t)
			if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteLaxMode || session.Path != "/" {
				t.Errorf("session cookie = %v, want HttpOnly, Secure, SameSite=Lax, Path=/", session)
			}
			guarded, user, _ := h.guarded()
			w := do(guarded, http.MethodGet, "/", session)
			if w.Code != http.StatusOK || w.Body.String() != secretPage || *user != "jan" {
				t.Errorf("guarded page: %d %q for user %q, want 200 for jan", w.Code, w.Body, *user)
			}
		})
	}
}

// Groups nobody asked for must not push the cookie over the browsers' limit.
func TestSignIn_manyGroups(t *testing.T) {
	h := newHarness(t)
	for i := range 16 {
		h.backend.claims.Groups = append(h.backend.claims.Groups, strings.Repeat(string(rune('a'+i)), 190))
	}
	session := h.signIn(t)
	if n := len(session.Name) + len(session.Value); n >= 4096 {
		t.Errorf("session cookie of %d bytes, want under 4096", n)
	}
	guarded, user, _ := h.guarded()
	if w := do(guarded, http.MethodGet, "/", session); w.Code != http.StatusOK || *user != "jan" {
		t.Errorf("guarded page: %d for user %q, want 200 for jan", w.Code, *user)
	}
}

func TestCallback_client(t *testing.T) {
	h := newHarness(t)
	h.signIn(t)
	if h.backend.gotClient != nil {
		t.Errorf("exchange ran with client %v, want none", h.backend.gotClient)
	}
	h.Client = &http.Client{}
	h.signIn(t)
	if h.backend.gotClient != h.Client {
		t.Errorf("exchange ran with client %v, want Deps.Client", h.backend.gotClient)
	}
}

func TestSession_endsAfterTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		session := h.signIn(t)
		if want := time.Now().Add(24 * time.Hour); !session.Expires.Equal(want) {
			t.Errorf("session cookie expires %v, want %v", session.Expires, want)
		}

		time.Sleep(SessionTTL - time.Second) // the bubble's clock
		guarded, _, called := h.guarded()
		if do(guarded, http.MethodGet, "/", session); !*called {
			t.Fatal("refused before the session's end")
		}

		time.Sleep(time.Second)
		h.assertRefused(t, session)
	})
}

func TestRequire_refuses(t *testing.T) {
	h := newHarness(t)
	session := h.signIn(t)
	otherKey, err := NewSessions(bytes.Repeat([]byte("x"), 32))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := otherKey.Issue(w, h.backend.claims); err != nil {
		t.Fatal(err)
	}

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
	t.Run("signed with another key", func(t *testing.T) { h.assertRefused(t, setCookie(w, SessionCookie)) })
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
			h := newHarness(t)
			state, cookies := h.login(t)
			if tc.prepare != nil {
				tc.prepare(h.backend)
			}
			query := url.Values{"code": {testCode}, "state": {state}}
			if tc.query != nil {
				query = tc.query(state)
			}

			w := do(h.Callback(), http.MethodGet, callbackURL(query), cookies...)

			if w.Code != http.StatusForbidden || w.Body.String() != failedPage || w.Header().Get("Location") != "" {
				t.Errorf("got %d %q, want the Failed page", w.Code, w.Body)
			}
			assertNoStore(t, w)
			if c := setCookie(w, SessionCookie); c != nil {
				t.Errorf("session cookie set: %v", c)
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
	h := newHarness(t)
	session := h.signIn(t)
	w := do(h.Logout(), http.MethodPost, PathLogout, session)
	if w.Code != http.StatusOK || w.Body.String() != signedOutPage {
		t.Errorf("got %d %q, want the SignedOut page", w.Code, w.Body)
	}
	assertNoStore(t, w)
	if c := setCookie(w, SessionCookie); c == nil || c.MaxAge >= 0 || c.Value != "" {
		t.Errorf("session cookie = %v, want it cleared", c)
	}
}

func TestLogout_origin(t *testing.T) {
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
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			r := httptest.NewRequest(http.MethodPost, "https://maloney.example"+PathLogout, nil)
			r.Header.Set(tc.header, tc.value)
			w := httptest.NewRecorder()
			h.Logout().ServeHTTP(w, r)
			assertNoStore(t, w)
			if tc.refused {
				if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
					t.Errorf("got %d, cookies %v, want 403 and none", w.Code, w.Result().Cookies())
				}
				return
			}
			if c := setCookie(w, SessionCookie); w.Code != http.StatusOK || c == nil || c.MaxAge >= 0 {
				t.Errorf("got %d, session cookie %v, want 200 and it cleared", w.Code, c)
			}
		})
	}
}

func TestUsername_noSession(t *testing.T) {
	if got := Username(httptest.NewRequest(http.MethodGet, "/", nil)); got != "" {
		t.Errorf("Username = %q, want none", got)
	}
}

func TestNewSessions_shortKey(t *testing.T) {
	if _, err := NewSessions(testKey[:31]); err == nil {
		t.Error("a 31 byte key was accepted")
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
