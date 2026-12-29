// Package auth is the login in front of maloney's pages: the admin token's
// form, the OIDC provider's flow beside it when one is configured, the
// logout, and the guard that sends everyone else to the login page.
package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/secret"
	"golang.org/x/oauth2"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/status"
)

// The paths the handlers are mounted at (Mount). The provider's callback is
// config.OIDCCallbackPath.
const (
	PathLogin  = "/login"
	PathLogout = "/logout"
	// PathOIDC starts the provider's login.
	PathOIDC = "/auth/login"
)

const (
	// SessionCookie holds the signed session.
	SessionCookie = "maloney_session"
	// CookiePrefix names the cookies of a login under way
	// (maloney_oidc_state, ...).
	CookiePrefix = "maloney_"
	// SessionTTL is how long a login lasts; nothing renews it.
	SessionTTL = 24 * time.Hour
	// AdminTokenUser is the user of a session the admin token opened: the
	// token names no person.
	AdminTokenUser = "admin-token"
)

// maxFormBytes caps the login form, which anyone may post: the longest token
// config accepts fits with every byte url-encoded as %XX, plus the field name.
const maxFormBytes = 4 * config.MaxAdminTokenBytes

// Provider holds the OIDC flow. It is empty while there is none, not
// configured or not reached yet, and read per request: a provider found after
// the start needs no restart.
type Provider = atomic.Pointer[kitauth.OIDC]

// Options is what New takes.
type Options struct {
	// AdminToken is the login that always works; empty is an error.
	AdminToken string
	// Provider nil is a login without OIDC.
	Provider *Provider
	// Client carries the callback's code exchange; nil leaves oauth2's
	// default, which has no timeout.
	Client *http.Client
	// Log nil is slog.Default().
	Log *slog.Logger
}

// Auth is the login's handlers and the guard.
type Auth struct {
	opt      Options
	sessions *kitauth.Sessions
}

// New is the login on opt. The session key is derived from the admin token:
// no second secret to manage, and a new token logs everyone out.
func New(opt Options) (*Auth, error) {
	// A key derived from an empty token is one anybody can derive.
	if opt.AdminToken == "" {
		return nil, errors.New("no admin token")
	}
	if opt.Provider == nil {
		opt.Provider = new(Provider)
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	sessions, err := kitauth.NewSessions(kitauth.SessionConfig{
		Name: SessionCookie, Key: kitauth.DeriveKey(opt.AdminToken, "maloney-session"), TTL: SessionTTL, Secure: true,
	})
	if err != nil {
		return nil, err
	}
	return &Auth{opt: opt, sessions: sessions}, nil
}

// OIDCConfig is the flow's configuration. The scopes are spelled out because
// kit's default adds groups, and Authelia refuses the whole request of a
// client that is not allowed that scope. Who may log in is the provider's
// decision, so no group either.
func OIDCConfig(issuer, clientID, clientSecret, redirectURL string) kitauth.OIDCConfig {
	return kitauth.OIDCConfig{
		Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		Scopes:       []string{"openid", "profile", "email"},
		CookiePrefix: CookiePrefix,
		Secure:       true,
	}
}

// Mount puts the login's routes on mux, outside Require: it is where Require
// sends a browser. A cross-origin post gets a 403: without it any site could
// log the user out, or log a browser in with a token of its own.
func (a *Auth) Mount(mux *http.ServeMux) {
	mux.Handle("GET "+PathLogin, noStore(a.form))
	mux.Handle("POST "+PathLogin, noStore(httpx.CrossOrigin(httpx.MaxBody(maxFormBytes)(http.HandlerFunc(a.submit))).ServeHTTP))
	mux.Handle("POST "+PathLogout, noStore(httpx.CrossOrigin(http.HandlerFunc(a.logout)).ServeHTTP))
	mux.Handle("GET "+PathOIDC, noStore(a.oidcStart))
	mux.Handle("GET "+config.OIDCCallbackPath, noStore(a.oidcCallback))
}

// Require lets any valid session through to next and sends everyone else to
// the login page, the page they asked for remembered. Kit marks the refusal
// no-store.
func (a *Auth) Require(next http.Handler) http.Handler {
	login := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isNavigation(r) {
			rememberNext(w, r)
		}
		http.Redirect(w, r, PathLogin, http.StatusSeeOther)
	})
	return a.sessions.Guard("", login, login)(next)
}

// Username is the logged-in user behind Require, "" without one.
func Username(r *http.Request) string {
	claims, ok := kitauth.FromContext(r.Context())
	if !ok {
		return ""
	}
	return claims.Username()
}

// form is the login page; a browser that is logged in already goes on.
func (a *Auth) form(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.sessions.Read(r); ok {
		goNext(w, r)
		return
	}
	a.page(w, r, status.LoginPage{Status: http.StatusOK})
}

// submit is the token form's post. The value is never echoed or logged: a
// wrong token is often a right one for something else. Both outcomes are
// logged with the address the access log carries, so guessing shows.
func (a *Auth) submit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			a.page(w, r, status.LoginPage{Status: http.StatusRequestEntityTooLarge, Error: "The form is too large.", TokenError: true})
			return
		}
		a.page(w, r, status.LoginPage{Status: http.StatusBadRequest, Error: "The form could not be read.", TokenError: true})
		return
	}
	ip := httpx.ClientIP(r, 0)
	if !secret.Match(r.PostFormValue("token"), a.opt.AdminToken) {
		a.opt.Log.WarnContext(r.Context(), "login_failed", "method", "admin_token", "ip", ip)
		a.page(w, r, status.LoginPage{Status: http.StatusUnauthorized, Error: "Login failed.", TokenError: true})
		return
	}
	if err := a.sessions.Issue(w, kitauth.Claims{Subject: AdminTokenUser}); err != nil {
		httpx.ServerError(w, r, err, "login failed")
		return
	}
	a.opt.Log.InfoContext(r.Context(), "login", "method", "admin_token", "ip", ip)
	goNext(w, r)
}

// logout ends maloney's session only; the provider's own stays. The login
// page it leads to goes nowhere by itself: a provider with a live session
// would log the user straight back in.
func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	a.sessions.Clear(w)
	http.Redirect(w, r, PathLogin, http.StatusSeeOther)
}

// oidcStart sends the browser to the provider.
func (a *Auth) oidcStart(w http.ResponseWriter, r *http.Request) {
	flow := a.opt.Provider.Load()
	if flow == nil {
		http.NotFound(w, r)
		return
	}
	flow.Start(w, r)
}

// oidcCallback finishes the login the provider redirected back from. A
// failure is answered with the login page, never a redirect: a provider with
// a live session of its own would send the browser straight back here.
func (a *Auth) oidcCallback(w http.ResponseWriter, r *http.Request) {
	flow := a.opt.Provider.Load()
	if flow == nil {
		http.NotFound(w, r)
		return
	}
	if a.opt.Client != nil {
		r = r.WithContext(context.WithValue(r.Context(), oauth2.HTTPClient, a.opt.Client))
	}
	claims, err := flow.Callback(w, r)
	if err == nil {
		// No group decides anything here, and a provider may send them
		// unasked: long names push the cookie over the browsers' 4 KB limit,
		// they drop it silently and the login loops.
		claims.Groups = nil
		err = a.sessions.Issue(w, claims)
	}
	if err != nil {
		// Only the error is logged: the URL carries the code and the state.
		a.opt.Log.WarnContext(r.Context(), "oidc_callback_failed", logging.Err(err))
		a.page(w, r, status.LoginPage{Status: http.StatusUnauthorized, Error: "Login did not complete.", Nested: true})
		return
	}
	a.opt.Log.InfoContext(r.Context(), "login", "method", "oidc", "user", claims.Username(), "subject", claims.Subject)
	goNext(w, r)
}

// page answers with the login page p, its paths filled in.
func (a *Auth) page(w http.ResponseWriter, r *http.Request, p status.LoginPage) {
	p.TokenPath = PathLogin
	if a.opt.Provider.Load() != nil {
		p.OIDCPath = PathOIDC
	}
	status.Login(p).ServeHTTP(w, r)
}

// noStore keeps every answer of h out of caches.
func noStore(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	})
}
