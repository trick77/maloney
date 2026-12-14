// Package bitbucket is the Bitbucket Data Center REST client one team's scan
// runs through: repositories, branches, the report PR and its comments. It
// holds no scan logic; callers hand it finished bodies and decide what an
// answer means.
package bitbucket

import (
	"bytes"
	"context"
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
)

// apiBase prefixes every core API path below.
const apiBase = "/rest/api/1.0"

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
// closed. A bound on silence, never on the download. Without it a connection
// that stalls mid-body holds the scan for good: ResponseHeaderTimeout covers
// the head only, and the scan's ctx need not carry a deadline.
const bodyIdleTimeout = 60 * time.Second

// StatusError is a non-2xx response. Callers branch on Status: 404 means a PR
// or branch is gone, 401/403 means the token lacks rights, 409 is a conflict
// (branch exists, branch moved past the source commit).
type StatusError struct {
	Method string
	Path   string
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Path, e.Status)
	}
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Body)
}

// Status returns the HTTP status of err, or 0 if err is not a StatusError.
func Status(err error) int {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status
	}
	return 0
}

// ThreadResolved reports whether err is Bitbucket refusing a reply because
// the thread is resolved: a 400 whose message says so, nothing else.
func ThreadResolved(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == http.StatusBadRequest &&
		strings.Contains(se.Body, "Reply cannot be made to resolved thread")
}

// ErrBodyIdle is a response body that sent nothing for the idle bound.
var ErrBodyIdle = errors.New("response body idle")

// Client talks to one Bitbucket instance as one team's account.
type Client struct {
	base        *url.URL
	token       string
	botUsername string
	http        *http.Client
	log         *slog.Logger
	idleTimeout time.Duration
}

// New builds the client for team's account. Every line it logs carries
// team=<team>.
func New(team string, cfg config.Bitbucket, log *slog.Logger) (*Client, error) {
	base, err := url.Parse(strings.TrimSuffix(cfg.BaseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse bitbucket.url: %w", err)
	}
	if base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("parse bitbucket.url: %q is not an absolute URL", cfg.BaseURL)
	}
	return &Client{
		base:        base,
		token:       cfg.Token,
		botUsername: cfg.Username,
		http: &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
				TLSHandshakeTimeout:   dialTimeout,
				ResponseHeaderTimeout: headerTimeout,
				ForceAttemptHTTP2:     true,
			},
			// Redirects are not followed: a 3xx would replay the bearer token
			// at the new host. Non-2xx, so a redirect cannot read as success.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:         log.With("team", team),
		idleTimeout: bodyIdleTimeout,
	}, nil
}

// BotUsername is the account's user slug: the author of the report PR and
// of its comments.
func (c *Client) BotUsername() string { return c.botUsername }

// repoPage is the escaped path of a repo's web pages.
func repoPage(project, repo string) string {
	return "/projects/" + seg(project) + "/repos/" + seg(repo)
}

// CommentURL is the comment's place in the PR overview, for a link a human
// follows from another comment. Built like the API paths (each segment
// escaped), so a key or slug that needs escaping links where it calls.
func (c *Client) CommentURL(project, repo string, prID, commentID int) string {
	u := withPath(*c.base, fmt.Sprintf("%s/pull-requests/%d/overview", repoPage(project, repo), prID))
	u.RawQuery = url.Values{"commentId": {strconv.Itoa(commentID)}}.Encode()
	return u.String()
}

// PRURL is a pull request's overview page on the Bitbucket at baseURL,
// built like the client's links (each segment escaped), without a client or
// a token; "" when baseURL is no absolute URL. Userinfo, query and fragment
// of baseURL are dropped.
func PRURL(baseURL, project, repo string, id int) string {
	u, err := url.Parse(strings.TrimSuffix(baseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment = nil, "", false, ""
	link := withPath(*u, fmt.Sprintf("%s/pull-requests/%d/overview", repoPage(project, repo), id))
	return link.String()
}

// CommitURL is one commit's page in its repository.
func (c *Client) CommitURL(project, repo, commit string) string {
	u := withPath(*c.base, repoPage(project, repo)+"/commits/"+seg(commit))
	return u.String()
}

// BrowseURL is a file's page at commit at, scrolled to line when line > 0,
// for a permalink a human follows. Each path segment is escaped (a space, a
// '#', a '?'), the slashes kept.
func (c *Client) BrowseURL(project, repo, path, at string, line int) string {
	u := withPath(*c.base, repoPage(project, repo)+"/browse/"+segs(strings.TrimPrefix(path, "/")))
	u.RawQuery = url.Values{"at": {at}}.Encode()
	if line > 0 {
		u.Fragment = strconv.Itoa(line)
	}
	return u.String()
}

// send authenticates and issues a request. The body comes back under the
// idle bound (idleBody).
func (c *Client) send(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	resp.Body = newIdleBody(resp.Body, c.idleTimeout)
	return resp, nil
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

// url builds an absolute URL from an escaped path (seg, segs), sent as it
// is: an escaped `/` stays inside its segment.
func (c *Client) url(path string, query url.Values) string {
	u := withPath(*c.base, path)
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

// withPath is base with the escaped path appended to its own.
func withPath(base url.URL, escaped string) url.URL {
	base.RawPath = base.EscapedPath() + escaped
	// The escapes come from url.PathEscape, so unescaping cannot fail.
	base.Path, _ = url.PathUnescape(base.RawPath)
	return base
}

// do issues a request and decodes a JSON response into out (nil to discard).
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode %s %s: %w", method, path, err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path, query), reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.send(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return statusError(method, path, resp)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode %s %s: %w", method, path, err)
	}
	return nil
}

// statusError drains the body (so the connection can be reused) and wraps it.
func statusError(method, path string, resp *http.Response) error {
	return &StatusError{
		Method: method,
		Path:   path,
		Status: resp.StatusCode,
		Body:   readErrorBody(resp.Body, errBodyLimit),
	}
}

// readErrorBody keeps the first limit bytes of an error answer as text and
// drains the rest.
func readErrorBody(r io.Reader, limit int64) string {
	body, _ := io.ReadAll(io.LimitReader(r, limit))
	_, _ = io.Copy(io.Discard, r)
	return strings.TrimSpace(strings.ToValidUTF8(string(body), "�"))
}
