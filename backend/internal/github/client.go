// Package github is the GitHub REST client one team's scan runs through:
// repositories, branches, the report PR and its review comments, and with an
// admin's token the webhook and the bot's access. It holds no scan logic;
// callers hand it finished bodies and decide what an answer means. A project
// is an owner (user or organization) here.
package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
)

// github.com serves its API on a host of its own; GitHub Enterprise Server
// serves it below the web address.
const (
	publicWeb        = "https://github.com"
	publicAPI        = "https://api.github.com"
	enterpriseAPI    = "/api/v3"
	apiVersion       = "2022-11-28"
	acceptedResponse = "application/vnd.github+json"
	userAgent        = "maloney"
)

// errBodyLimit caps how much of an error response is kept for the message.
const errBodyLimit = 2000

// dialTimeout and headerTimeout bound connecting and waiting for the response
// head. Deliberately not an http.Client.Timeout: that one covers reading the
// body too. The caller's context bounds the total instead; bodyIdleTimeout
// bounds silence.
const (
	dialTimeout   = 30 * time.Second
	headerTimeout = 30 * time.Second
)

// bodyIdleTimeout is how long a response body may send nothing before it is
// closed. A bound on silence, never on the download: ResponseHeaderTimeout
// covers the head only, and the scan's ctx need not carry a deadline.
const bodyIdleTimeout = 60 * time.Second

// ErrBodyIdle is a response body that sent nothing for the idle bound.
var ErrBodyIdle = errors.New("response body idle")

// Client talks to one GitHub instance as one account.
type Client struct {
	// web is the base of the pages a human opens, api the one of the REST API.
	web, api    *url.URL
	token       string
	botUsername string
	transport   *forge.Transport
	http        *http.Client
	log         *slog.Logger
	idleTimeout time.Duration
}

var (
	_ forge.Client = (*Client)(nil)
	_ forge.Admin  = (*Client)(nil)
)

// New builds the client for team's account. Every line it logs carries
// team=<team>.
func New(team string, cfg config.Forge, log *slog.Logger) (*Client, error) {
	raw := strings.TrimSuffix(cfg.BaseURL, "/")
	web, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse github.url: %w", err)
	}
	if web.Scheme == "" || web.Host == "" {
		return nil, fmt.Errorf("parse github.url: %q is not an absolute URL", cfg.BaseURL)
	}
	api := withPath(*web, enterpriseAPI)
	if strings.EqualFold(raw, publicWeb) {
		public, err := url.Parse(publicAPI)
		if err != nil {
			return nil, err
		}
		api = *public
	}
	transport := forge.NewTransport(&http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: headerTimeout,
		ForceAttemptHTTP2:     true,
	}, team)
	return &Client{
		web:         web,
		api:         &api,
		token:       cfg.Token,
		botUsername: cfg.Username,
		transport:   transport,
		http: &http.Client{
			Transport: transport,
			// Redirects are not followed: a 3xx would replay the bearer token
			// at the new host. Non-2xx, so a redirect cannot read as success.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:         log.With("team", team),
		idleTimeout: bodyIdleTimeout,
	}, nil
}

// OnFailure sets who is told of every failed API request (forge.Transport),
// those of the client's WithToken copies too.
func (c *Client) OnFailure(fn forge.FailureFunc) { c.transport.OnFailure(fn) }

// WithToken is the same GitHub on the caller's own token, a refusal of which
// is reported to nobody (forge.Transport.ForCaller).
func (c *Client) WithToken(token string) forge.Admin {
	admin, hc := *c, *c.http
	hc.Transport = c.transport.ForCaller()
	admin.token, admin.http = token, &hc
	return &admin
}

// BotUsername is the account's login: the author of the report PR and of its
// comments.
func (c *Client) BotUsername() string { return c.botUsername }

// gitUser is the user name git sends beside the token. github.com reads the
// account off the token and ignores the name, but wants one; an app's
// installation token wants this one.
const gitUser = "x-access-token"

// GitAuthHeader is the Authorization header git clones with: Basic, since
// github.com takes no Bearer for git. A secret: never logged.
func (c *Client) GitAuthHeader() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(gitUser+":"+c.token))
}

// BrowseURL is a file's page at commit at, scrolled to line when line > 0.
// Each path segment is escaped (a space, a '#', a '?'), the slashes kept.
func (c *Client) BrowseURL(project, repo, path, at string, line int) string {
	u := withPath(*c.web, "/"+seg(project)+"/"+seg(repo)+"/blob/"+seg(at)+"/"+segs(strings.TrimPrefix(path, "/")))
	if line > 0 {
		u.Fragment = "L" + strconv.Itoa(line)
	}
	return u.String()
}

// seg escapes one path segment. `.` and `..` survive escaping; the callers'
// validation keeps them out (config.Forge.ValidProject, ValidRepo).
func seg(s string) string { return url.PathEscape(s) }

// segs escapes a slash-separated path segment by segment, slashes kept.
func segs(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = seg(s)
	}
	return strings.Join(parts, "/")
}

// withPath is base with the escaped path appended to its own.
func withPath(base url.URL, escaped string) url.URL {
	base.RawPath = base.EscapedPath() + escaped
	// The escapes come from url.PathEscape, so unescaping cannot fail.
	base.Path, _ = url.PathUnescape(base.RawPath)
	return base
}

// do issues a request and decodes a JSON response into out (nil to discard).
// path is escaped already.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	_, err := c.call(ctx, method, path, query, body, out)
	return err
}

// call is do that also returns the response's headers.
func (c *Client) call(ctx context.Context, method, path string, query url.Values, body, out any) (http.Header, error) {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode %s %s: %w", method, path, err)
		}
		reader = bytes.NewReader(buf)
	}
	u := withPath(*c.api, path)
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", acceptedResponse)
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	resp.Body = newIdleBody(resp.Body, c.idleTimeout)
	defer func() { _ = resp.Body.Close() }()

	if movedRepo(path, resp.StatusCode) {
		// Neither the Location nor GitHub's body, which repeats it.
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, &forge.StatusError{
			Method: method,
			Path:   path,
			Status: http.StatusNotFound,
			Body:   fmt.Sprintf("the repository moved: renamed or transferred (GitHub answered HTTP %d)", resp.StatusCode),
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &forge.StatusError{
			Method: method,
			Path:   path,
			Status: resp.StatusCode,
			Body:   readErrorBody(resp.Body, errBodyLimit),
		}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.Header, nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return nil, fmt.Errorf("decode %s %s: %w", method, path, err)
	}
	return resp.Header, nil
}

// movedRepo reports a redirect on a repository's path: GitHub's answer for a
// repo that no longer lives under this name, which callers take as gone.
func movedRepo(path string, status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return strings.HasPrefix(path, "/repos/")
	}
	return false
}

// readErrorBody keeps the first limit bytes of an error answer as text and
// drains the rest, so the connection can be reused.
func readErrorBody(r io.Reader, limit int64) string {
	body, _ := io.ReadAll(io.LimitReader(r, limit))
	_, _ = io.Copy(io.Discard, r)
	return strings.TrimSpace(strings.ToValidUTF8(string(body), "�"))
}

// remap gives a refusal GitHub answers as from with text in its body the
// status callers branch on; any other error stays as it is.
func remap(err error, from int, text string, to int) error {
	var se *forge.StatusError
	if !errors.As(err, &se) || se.Status != from || !strings.Contains(se.Body, text) {
		return err
	}
	mapped := *se
	mapped.Status = to
	return &mapped
}

// pageSize is the page size for every paged collection, GitHub's largest.
const pageSize = "100"

// walkPages walks a collection page by page until done returns true, fetching
// no page past that one. Of the next page's link only the query is used, on
// the path asked for: the token goes to no address an answer names. A link
// already followed is an error, so a server repeating itself can neither spin
// this forever nor pass off a cut list as whole.
func walkPages[V any](ctx context.Context, c *Client, path string, done func([]V) bool) error {
	query := url.Values{"per_page": {pageSize}}
	seen := map[string]bool{}
	for {
		seen[query.Encode()] = true
		var values []V
		header, err := c.call(ctx, http.MethodGet, path, query, nil, &values)
		if err != nil {
			return err
		}
		if done(values) {
			return nil
		}
		next := nextLink(header)
		if next == "" {
			return nil
		}
		u, err := url.Parse(next)
		if err != nil {
			return fmt.Errorf("GET %s: next page: %w", path, err)
		}
		query = u.Query()
		if seen[query.Encode()] {
			return fmt.Errorf("GET %s: the next page is one read already", path)
		}
	}
}

// nextLink is the rel="next" target of a Link header, "" for none.
func nextLink(h http.Header) string {
	rest := strings.Join(h.Values("Link"), ",")
	for {
		_, after, ok := strings.Cut(rest, "<")
		if !ok {
			return ""
		}
		target, params, ok := strings.Cut(after, ">")
		if !ok {
			return ""
		}
		// The parameters end where the next link starts.
		params, _, _ = strings.Cut(params, "<")
		for p := range strings.SplitSeq(params, ";") {
			if strings.Trim(p, " ,") == `rel="next"` {
				return target
			}
		}
		rest = strings.TrimPrefix(after, target+">")
	}
}

// idleBody closes the body once it has been silent for d, re-armed by every
// read that returns a byte. Closing is what interrupts a Read already blocked
// in the kernel; the read then reports ErrBodyIdle rather than the
// transport's "read on closed body".
type idleBody struct {
	rc    io.ReadCloser
	d     time.Duration
	fired atomic.Bool

	// mu orders re-arming against Close: a Read returning bytes as the caller
	// closes the body must not start the stopped timer again.
	mu     sync.Mutex
	timer  *time.Timer
	closed bool
}

func newIdleBody(rc io.ReadCloser, d time.Duration) *idleBody {
	b := &idleBody{rc: rc, d: d}
	b.timer = time.AfterFunc(d, func() {
		b.fired.Store(true)
		_ = rc.Close()
	})
	return b
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	// Only a read the close broke is idle: one that ended the body, or
	// returned bytes, as the timer fired completed in time.
	if err != nil && err != io.EOF && b.fired.Load() {
		return n, fmt.Errorf("%w for %s", ErrBodyIdle, b.d)
	}
	if n > 0 {
		b.mu.Lock()
		if !b.closed {
			b.timer.Reset(b.d)
		}
		b.mu.Unlock()
	}
	return n, err
}

func (b *idleBody) Close() error {
	b.mu.Lock()
	b.closed = true
	b.timer.Stop()
	b.mu.Unlock()
	return b.rc.Close()
}
