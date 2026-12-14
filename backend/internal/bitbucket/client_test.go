package bitbucket

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/ship/kit/waittest"
)

// recorded is one request the fake server saw.
type recorded struct {
	Method string
	Path   string
	// Raw is the path as sent, escapes kept: Path cannot tell `a%2Fb` from
	// `a/b`.
	Raw    string
	Query  url.Values
	Header http.Header
	Body   map[string]any
}

// fake is a Bitbucket stand-in: one handler, every request recorded.
type fake struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	seen    []recorded
	handler func(w http.ResponseWriter, r *http.Request)
}

func testConfig(base string) config.Bitbucket {
	return config.Bitbucket{BaseURL: base, Token: "test-token", Username: "bot-user"}
}

func newFakeLog(t *testing.T, log *slog.Logger, handler func(w http.ResponseWriter, r *http.Request)) (*fake, *Client) {
	t.Helper()
	f := &fake{t: t, handler: handler}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _, _ := strings.Cut(r.RequestURI, "?")
		rec := recorded{Method: r.Method, Path: r.URL.Path, Raw: raw, Query: r.URL.Query(), Header: r.Header.Clone()}
		if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
			_ = json.Unmarshal(raw, &rec.Body)
		}
		f.mu.Lock()
		f.seen = append(f.seen, rec)
		f.mu.Unlock()
		f.handler(w, r)
	}))
	t.Cleanup(f.srv.Close)

	c, err := New("plat", testConfig(f.srv.URL), log)
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func newFake(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*fake, *Client) {
	t.Helper()
	return newFakeLog(t, slog.New(slog.DiscardHandler), handler)
}

func (f *fake) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

func (f *fake) at(i int) recorded {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if i >= len(f.seen) {
		f.t.Fatalf("request %d not recorded (%d seen)", i, len(f.seen))
	}
	return f.seen[i]
}

func (f *fake) last() recorded {
	f.t.Helper()
	n := f.calls()
	if n == 0 {
		f.t.Fatal("no request recorded")
	}
	return f.at(n - 1)
}

// jsonReply replies with status and a JSON body.
func jsonReply(status int, body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// replies serves one canned response per call, in order, and repeats the last
// one after that.
func replies(bodies ...string) func(http.ResponseWriter, *http.Request) {
	var mu sync.Mutex
	var n int
	return func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		body := bodies[len(bodies)-1]
		if n < len(bodies) {
			body = bodies[n]
		}
		n++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
	}
}

// --- construction and URLs ---------------------------------------------------

func TestNewRefusesARelativeURL(t *testing.T) {
	for _, raw := range []string{"bitbucket.example", "/rest", "http://[::1"} {
		if _, err := New("plat", testConfig(raw), slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("New(%q) = nil error, want a refusal", raw)
		} else if strings.Contains(err.Error(), "test-token") {
			t.Errorf("error carries the token: %v", err)
		}
	}
}

func TestNewKeepsAContextPath(t *testing.T) {
	c, err := New("plat", testConfig("https://bb.example/bitbucket/"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.CommitURL("P", "r", "abc"); got != "https://bb.example/bitbucket/projects/P/repos/r/commits/abc" {
		t.Errorf("CommitURL = %q", got)
	}
	if c.BotUsername() != "bot-user" {
		t.Errorf("BotUsername = %q", c.BotUsername())
	}
}

func TestCommentURL(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{}`))
	got := c.CommentURL("PROJ", "a b", 7, 501)
	if !strings.HasSuffix(got, "/projects/PROJ/repos/a%20b/pull-requests/7/overview?commentId=501") ||
		strings.Contains(got, "/rest/") || strings.Contains(got, "//projects") {
		t.Errorf("CommentURL = %q", got)
	}
}

func TestPRURL(t *testing.T) {
	for _, tc := range []struct{ base, want string }{
		{"https://bb.example/ctx/", "https://bb.example/ctx/projects/P/repos/a%20b/pull-requests/7/overview"},
		{"https://u:p@bb.example?x=1#f", "https://bb.example/projects/P/repos/a%20b/pull-requests/7/overview"},
		{"not a url", ""},
		{"://", ""},
	} {
		if got := PRURL(tc.base, "P", "a b", 7); got != tc.want {
			t.Errorf("PRURL(%q) = %q, want %q", tc.base, got, tc.want)
		}
	}
}

func TestCommitURL(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{}`))
	if got := c.CommitURL("PROJ", "my repo", "abc"); got != c.base.String()+"/projects/PROJ/repos/my%20repo/commits/abc" {
		t.Errorf("CommitURL = %q", got)
	}
}

func TestBrowseURL(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{}`))
	base := c.base.String()
	for _, tc := range []struct {
		path string
		line int
		want string
	}{
		{"src/a b#c.go", 12, "/projects/PROJ/repos/api/browse/src/a%20b%23c.go?at=abc123#12"},
		{"/src/main.go", 0, "/projects/PROJ/repos/api/browse/src/main.go?at=abc123"},
		{"src/main.go", -1, "/projects/PROJ/repos/api/browse/src/main.go?at=abc123"},
	} {
		if got := c.BrowseURL("PROJ", "api", tc.path, "abc123", tc.line); got != base+tc.want {
			t.Errorf("BrowseURL(%q, %d) = %q, want %q", tc.path, tc.line, got, base+tc.want)
		}
	}
}

// A key or slug never adds a path segment to a link: `/`, `?` and `#` are
// escaped inside their own.
func TestLinksEscapeEverySegment(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{}`))
	base := c.base.String()
	for got, want := range map[string]string{
		c.CommentURL("X/..", "a?b", 7, 1):               base + "/projects/X%2F../repos/a%3Fb/pull-requests/7/overview?commentId=1",
		c.CommitURL("X/", "r#1", "c/d"):                 base + "/projects/X%2F/repos/r%231/commits/c%2Fd",
		c.BrowseURL("X/", "r", "a/b?c", "s", 0):         base + "/projects/X%2F/repos/r/browse/a/b%3Fc?at=s",
		PRURL("https://bb.example/ctx", "X/", "a b", 7): "https://bb.example/ctx/projects/X%2F/repos/a%20b/pull-requests/7/overview",
	} {
		if got != want {
			t.Errorf("link = %q, want %q", got, want)
		}
	}
}

// --- errors -------------------------------------------------------------------

func TestStatusErrorMessage(t *testing.T) {
	_, c := newFake(t, jsonReply(http.StatusForbidden, "  denied\xff  "))
	_, err := c.RepoInfo(context.Background(), "P", "r")
	if Status(err) != http.StatusForbidden {
		t.Fatalf("err = %v, want a 403", err)
	}
	if want := "GET /rest/api/1.0/projects/P/repos/r: HTTP 403: denied�"; err.Error() != want {
		t.Errorf("message = %q, want %q", err.Error(), want)
	}
	if strings.Contains(err.Error(), "test-token") {
		t.Errorf("error carries the token: %v", err)
	}
	bare := &StatusError{Method: "GET", Path: "/x", Status: 500}
	if bare.Error() != "GET /x: HTTP 500" {
		t.Errorf("bare message = %q", bare.Error())
	}
	if Status(errors.New("other")) != 0 || Status(nil) != 0 {
		t.Error("Status of a non-StatusError must be 0")
	}
}

// The error body kept for the message is capped; the rest is drained.
func TestStatusErrorBodyIsCapped(t *testing.T) {
	_, c := newFake(t, jsonReply(http.StatusInternalServerError, strings.Repeat("x", 3*errBodyLimit)))
	_, err := c.RepoInfo(context.Background(), "P", "r")
	var se *StatusError
	if !errors.As(err, &se) || len(se.Body) != errBodyLimit {
		t.Fatalf("err = %T, body %d bytes, want %d", err, len(se.Body), errBodyLimit)
	}
}

// Only Bitbucket's own refusal reads as a resolved thread; any other 400 or
// status stays a failure.
func TestThreadResolved(t *testing.T) {
	refused := `{"errors":[{"message":"Reply cannot be made to resolved thread."}]}`
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"refused":   {&StatusError{Status: 400, Body: refused}, true},
		"other 400": {&StatusError{Status: 400, Body: `{"errors":[{"message":"bad"}]}`}, false},
		"409":       {&StatusError{Status: 409, Body: refused}, false},
		"plain":     {errors.New("x"), false},
	} {
		if got := ThreadResolved(tc.err); got != tc.want {
			t.Errorf("%s: ThreadResolved = %v, want %v", name, got, tc.want)
		}
	}
}

func TestUndecodableAnswerFails(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `not json`))
	if _, err := c.DefaultBranch(context.Background(), "P", "r"); err == nil || Status(err) != 0 {
		t.Errorf("err = %v, want a decode error", err)
	}
}

func TestUnencodableBodyFails(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{}`))
	if err := c.do(context.Background(), http.MethodPost, "/x", nil, func() {}, nil); err == nil {
		t.Error("an unencodable body must fail")
	}
	if f.calls() != 0 {
		t.Errorf("%d requests went out, want none", f.calls())
	}
}

func TestTransportErrorSurfaces(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{}`))
	c.base.Host = "127.0.0.1:1" // nothing listens there
	if _, err := c.RepoInfo(context.Background(), "P", "r"); err == nil || Status(err) != 0 {
		t.Errorf("err = %v, want a transport error", err)
	}
}

// --- paging -------------------------------------------------------------------

func TestPagedWalksEveryPage(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("start") {
		case "0":
			jsonReply(200, `{"values":[{"slug":"a"}],"isLastPage":false,"nextPageStart":100}`)(w, nil)
		default:
			jsonReply(200, `{"values":[{"slug":"b"}],"isLastPage":true}`)(w, nil)
		}
	})
	got, err := c.ListProjectRepos(context.Background(), "PROJ")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Slug != "a" || got[1].Slug != "b" {
		t.Fatalf("values = %v", got)
	}
	if f.calls() != 2 {
		t.Errorf("made %d requests, want 2", f.calls())
	}
	if got := f.at(0).Query.Get("limit"); got != "100" {
		t.Errorf("limit = %q, want 100", got)
	}
	if got := f.at(1).Query.Get("start"); got != "100" {
		t.Errorf("second start = %q, want 100", got)
	}
}

// A response without isLastPage is the last page: never loop on a silent server.
func TestPagedStopsWhenIsLastPageAbsent(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"values":[{"slug":"a"}]}`))
	got, err := c.ListProjectRepos(context.Background(), "PROJ")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || f.calls() != 1 {
		t.Errorf("got %d values in %d calls, want 1 in 1", len(got), f.calls())
	}
}

// A server echoing its offset must not spin the loop forever.
func TestPagedStopsWhenNextPageStartDoesNotAdvance(t *testing.T) {
	for _, body := range []string{
		`{"values":[{"slug":"a"}],"isLastPage":false,"nextPageStart":0}`,
		`{"values":[{"slug":"a"}],"isLastPage":false}`,
	} {
		f, c := newFake(t, jsonReply(200, body))
		if _, err := c.ListProjectRepos(context.Background(), "PROJ"); err != nil {
			t.Fatal(err)
		}
		if f.calls() != 1 {
			t.Errorf("%s: made %d requests, want 1: a non-advancing offset must stop the walk", body, f.calls())
		}
	}
}

// --- transport behaviour -----------------------------------------------------

// Redirects are not followed: a 3xx would replay the bearer token at the new
// host. It is reported as a StatusError, so it cannot read as success.
func TestRedirectsAreNotFollowed(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/elsewhere", http.StatusMovedPermanently)
	})
	_, err := c.RepoInfo(context.Background(), "P", "r")
	if Status(err) != http.StatusMovedPermanently {
		t.Fatalf("err = %v, want a 301 StatusError", err)
	}
	if f.calls() != 1 {
		t.Errorf("server saw %d requests, want 1", f.calls())
	}
}

func TestRequestsCarryTheBearerToken(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"id":"refs/heads/main"}`))
	if _, err := c.DefaultBranch(context.Background(), "P", "r"); err != nil {
		t.Fatal(err)
	}
	h := f.last().Header
	if h.Get("Authorization") != "Bearer test-token" || h.Get("Accept") != "application/json" {
		t.Errorf("headers = %v", h)
	}
	if h.Get("Content-Type") != "" {
		t.Errorf("a GET without body sent Content-Type %q", h.Get("Content-Type"))
	}
}

// Every line logged about a team's account carries team=, never the token.
func TestLogLinesCarryTheTeam(t *testing.T) {
	var buf bytes.Buffer
	_, c := newFakeLog(t, slog.New(slog.NewTextHandler(&buf, nil)), jsonReply(200, `{"id":"refs/heads/scan"}`))
	if err := c.CreateBranch(context.Background(), "PROJ", "api", "scan", "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	if !strings.Contains(line, "team=plat") || !strings.Contains(line, "at=0123456789\n") {
		t.Errorf("log line = %q, want team=plat and the short SHA", line)
	}
	if strings.Contains(line, "test-token") {
		t.Errorf("log line carries the token: %q", line)
	}
}

// A body that stops mid-way without closing must not hold the scan: the
// read gives up after the idle bound without a byte.
func TestStalledBodyGivesUp(t *testing.T) {
	blocked := make(chan struct{})
	defer close(blocked)
	_, c := newFake(t, func(w http.ResponseWriter, _ *http.Request) {
		w.(http.Flusher).Flush() // chunked: no Content-Length
		_, _ = io.WriteString(w, `{"id": "refs/heads/mas`)
		w.(http.Flusher).Flush()
		<-blocked // never send the rest, never close
	})
	c.idleTimeout = 100 * time.Millisecond

	done := make(chan error, 1)
	go func() {
		_, err := c.DefaultBranch(context.Background(), "PROJ", "my-repo")
		done <- err
	}()
	err := waittest.Recv(t, "the read giving up on a silent body", done)
	if !errors.Is(err, ErrBodyIdle) {
		t.Fatalf("err = %v, want ErrBodyIdle", err)
	}
}

// A body that trickles, a byte now and then, is alive: the bound re-arms on
// every read and the read completes, past the bound in all.
func TestTricklingBodyCompletes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		b := newIdleBody(pr, 2*time.Second)
		go func() {
			for range 6 {
				_, _ = io.WriteString(pw, "x")
				time.Sleep(400 * time.Millisecond)
			}
			_ = pw.Close()
		}()
		start := time.Now()
		got, err := io.ReadAll(b)
		if err != nil || string(got) != "xxxxxx" {
			t.Fatalf("got %q, %v; want the whole body", got, err)
		}
		if elapsed := time.Since(start); elapsed <= 2*time.Second {
			t.Errorf("read took %s, want past the 2s bound", elapsed)
		}
		_ = b.Close()
	})
}

// Silence after the last byte fires the bound exactly once it has passed.
func TestSilentBodyFiresAtTheBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		b := newIdleBody(pr, 2*time.Second)
		go func() { _, _ = io.WriteString(pw, "x") }()
		start := time.Now()
		got, err := io.ReadAll(b)
		if !errors.Is(err, ErrBodyIdle) || string(got) != "x" {
			t.Fatalf("got %q, %v; want the byte, then ErrBodyIdle", got, err)
		}
		if elapsed := time.Since(start); elapsed != 2*time.Second {
			t.Errorf("fired after %s, want 2s", elapsed)
		}
		_ = b.Close()
	})
}

// A closed body stops its timer: nothing fires later.
func TestClosedBodyStopsTheTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pr, _ := io.Pipe()
		b := newIdleBody(pr, time.Second)
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if b.fired.Load() {
			t.Error("the idle bound fired on a closed body")
		}
	})
}
