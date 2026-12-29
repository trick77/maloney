package auth

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// nextCookie holds the page a logged-out browser asked for, so the login
	// can send it back there.
	nextCookie = "maloney_next"
	// nextTTL is how long the page outlives an abandoned login.
	nextTTL = 10 * time.Minute
)

// isNavigation reports whether r loads a page: the login page's own requests
// (an icon, a prefetch) would otherwise overwrite the page asked for. Accept
// stands in where a browser sends no Sec-Fetch-Mode.
func isNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// rememberNext keeps r's page for goNext. Escaped: a query may hold bytes
// net/http drops from a cookie value.
func rememberNext(w http.ResponseWriter, r *http.Request) {
	setNext(w, url.QueryEscape(r.URL.RequestURI()), int(nextTTL/time.Second))
}

// goNext sends the browser to the remembered page, the status page without
// one, and forgets it.
func goNext(w http.ResponseWriter, r *http.Request) {
	to := "/"
	if c, err := r.Cookie(nextCookie); err == nil {
		setNext(w, "", -1)
		if v, err := url.QueryUnescape(c.Value); err == nil {
			to = safeNext(v)
		}
	}
	http.Redirect(w, r, to, http.StatusSeeOther) //nolint:gosec // G710: safeNext lets only a path on this host through
}

func setNext(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: nextCookie, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode})
}

// safeNext is s when it is a path on this host, else "/". A cookie is client
// input: "//evil.example" and "/\evil.example" name another host to a
// browser. Control bytes are refused too: a browser strips a tab or a newline
// from a URL, and "/\t/evil.example" becomes "//evil.example".
func safeNext(s string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") ||
		strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "/"
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return s
}
