// Package auth is the browser sign-in for maloney's pages: the OIDC login,
// callback and logout handlers, and the guard in front of the pages.
package auth

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"golang.org/x/oauth2"
)

// The patterns the handlers are mounted under, and the paths pages link to.
const (
	RouteLogin    = "GET /auth/login"
	RouteCallback = "GET /auth/callback"
	RouteLogout   = "POST /auth/logout"
	PathLogin     = "/auth/login"
	PathLogout    = "/auth/logout"
)

const (
	// SessionCookie holds the signed session.
	SessionCookie = "maloney_session"
	// CookiePrefix names the cookies of a login under way
	// (maloney_oidc_state, ...).
	CookiePrefix = "maloney_"
	// SessionTTL is how long a sign-in lasts; nothing renews it.
	SessionTTL = 24 * time.Hour
)

// Flow is the login half; kit's *auth.OIDC satisfies it.
type Flow interface {
	Start(w http.ResponseWriter, r *http.Request)
	Callback(w http.ResponseWriter, r *http.Request) (kitauth.Claims, error)
}

// Deps is what the handlers need.
type Deps struct {
	Sessions *kitauth.Sessions
	Flow     Flow
	// Failed is the page a failed callback shows, SignedOut the one after
	// logout. Neither may redirect to the login: a provider that still has
	// its own session would sign the user straight back in, or loop.
	Failed    http.Handler
	SignedOut http.Handler
	// Client carries the callback's code exchange; nil leaves oauth2's
	// default, which has no timeout.
	Client *http.Client
	// Log nil is slog.Default().
	Log *slog.Logger
}

// NewSessions signs session cookies with key, 32 bytes or more.
func NewSessions(key []byte) (*kitauth.Sessions, error) {
	return kitauth.NewSessions(kitauth.SessionConfig{
		Name: SessionCookie, Key: key, TTL: SessionTTL, Secure: true,
	})
}

// OIDCConfig is the flow's configuration. The scopes are spelled out because
// kit's default adds groups, and Authelia refuses the whole request of a
// client that is not allowed that scope. Who may sign in is the provider's
// decision, so no group either.
func OIDCConfig(issuer, clientID, clientSecret, redirectURL string) kitauth.OIDCConfig {
	return kitauth.OIDCConfig{
		Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		Scopes:       []string{"openid", "profile", "email"},
		CookiePrefix: CookiePrefix,
		Secure:       true,
	}
}

// Login sends the browser to the provider.
func (d Deps) Login() http.Handler {
	return noStore(d.Flow.Start)
}

// Callback finishes the login the provider redirected back from. A failure
// is answered with a page, never a redirect: a provider with a live session
// of its own would send the browser straight back here.
func (d Deps) Callback() http.Handler {
	return noStore(func(w http.ResponseWriter, r *http.Request) {
		if d.Client != nil {
			r = r.WithContext(context.WithValue(r.Context(), oauth2.HTTPClient, d.Client))
		}
		// Only the error is logged: the URL carries the code and the state.
		claims, err := d.Flow.Callback(w, r)
		if err != nil {
			d.log().WarnContext(r.Context(), "oidc_callback_failed", logging.Err(err))
			d.Failed.ServeHTTP(w, r)
			return
		}
		// No group decides anything here, and a provider may send them
		// unasked: long names push the cookie over the browsers' 4 KB limit,
		// they drop it silently and the sign-in loops.
		claims.Groups = nil
		if err := d.Sessions.Issue(w, claims); err != nil {
			d.log().ErrorContext(r.Context(), "session_issue_failed", logging.Err(err))
			d.Failed.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
	})
}

// Logout ends maloney's session only; the provider's own stays. A
// cross-origin post gets a 403: clearing the cookie needs no session with the
// request, so any site could sign the user out.
func (d Deps) Logout() http.Handler {
	return noStore(httpx.CrossOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.Sessions.Clear(w)
		d.SignedOut.ServeHTTP(w, r)
	})).ServeHTTP)
}

// Require lets any valid session through to next and sends everyone else to
// the login. Kit marks the refusal no-store.
func (d Deps) Require(next http.Handler) http.Handler {
	login := http.RedirectHandler(PathLogin, http.StatusFound)
	return d.Sessions.Guard("", login, login)(next)
}

// Username is the signed-in user behind Require, "" without one.
func Username(r *http.Request) string {
	claims, ok := kitauth.FromContext(r.Context())
	if !ok {
		return ""
	}
	return claims.Username()
}

func (d Deps) log() *slog.Logger {
	if d.Log == nil {
		return slog.Default()
	}
	return d.Log
}

// noStore keeps every answer of h out of caches.
func noStore(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	})
}
