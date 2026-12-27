package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

const (
	owner = fakes.SeedProject
	repo  = fakes.SeedVulnerable
)

// env is the fake GitHub with the bot's client on it.
type env struct {
	f   *fakes.Server
	srv *httptest.Server
	dir string
	bot *Client
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	f, err := fakes.New(fakes.Options{Dir: dir, GitBin: gittest.Bin(t), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f.Handler())
	t.Cleanup(srv.Close)
	e := &env{f: f, srv: srv, dir: dir}
	e.bot = e.client(t, fakes.BotToken)
	return e
}

func (e *env) client(t *testing.T, token string) *Client {
	t.Helper()
	return newClient(t, e.srv.URL, token)
}

// bare is the repository's directory on the fake.
func (e *env) bare() string { return filepath.Join(e.dir, "shop", repo+".git") }

func newClient(t *testing.T, base, token string) *Client {
	t.Helper()
	c, err := New("plat", config.Forge{Kind: config.KindGitHub, BaseURL: base, Token: token, Username: fakes.BotUser},
		slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// recorded is one request a stub saw; Raw is the path as sent, escapes kept.
type recorded struct {
	Method, Raw string
	Query       url.Values
	Header      http.Header
	Body        map[string]any
}

// stub answers what the fake cannot, every request recorded.
type stub struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []recorded
}

func newStub(t *testing.T, handler http.HandlerFunc) (*stub, *Client) {
	t.Helper()
	s := &stub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _, _ := strings.Cut(r.RequestURI, "?")
		rec := recorded{Method: r.Method, Raw: raw, Query: r.URL.Query(), Header: r.Header.Clone()}
		if body, _ := io.ReadAll(r.Body); len(body) > 0 {
			_ = json.Unmarshal(body, &rec.Body)
		}
		s.mu.Lock()
		s.seen = append(s.seen, rec)
		s.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s, newClient(t, s.srv.URL, "test-token")
}

func (s *stub) requests() []recorded {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recorded(nil), s.seen...)
}

func reply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// routes answers by "METHOD path" (below /api/v3), 404 for anything else.
func routes(answers map[string]http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h, ok := answers[r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api/v3")]
		if !ok {
			h = reply(http.StatusNotFound, `{"message":"Not Found"}`)
		}
		h(w, r)
	}
}

func TestNewRefusesARelativeURL(t *testing.T) {
	for _, raw := range []string{"github.example", "/api", "http://[::1"} {
		_, err := New("plat", config.Forge{BaseURL: raw, Token: "test-token"}, slog.New(slog.DiscardHandler))
		if err == nil {
			t.Errorf("New(%q) = nil error, want a refusal", raw)
		} else if strings.Contains(err.Error(), "test-token") {
			t.Errorf("error carries the token: %v", err)
		}
	}
}

func TestAPIBase(t *testing.T) {
	for base, want := range map[string]string{
		"https://github.com":         "https://api.github.com",
		"https://github.com/":        "https://api.github.com",
		"https://ghe.example":        "https://ghe.example/api/v3",
		"https://example.com/github": "https://example.com/github/api/v3",
	} {
		c := newClient(t, base, "x")
		if got := c.api.String(); got != want {
			t.Errorf("api of %s = %s, want %s", base, got, want)
		}
		if got := c.web.String(); got != strings.TrimSuffix(base, "/") {
			t.Errorf("web of %s = %s", base, got)
		}
	}
}

func TestBrowseURL(t *testing.T) {
	c := newClient(t, "https://github.com", "x")
	for _, tc := range []struct {
		path string
		line int
		want string
	}{
		{"src/a b#c.go", 12, "https://github.com/acme/api/blob/abc123/src/a%20b%23c.go#L12"},
		{"/src/main.go", 0, "https://github.com/acme/api/blob/abc123/src/main.go"},
		{"src/main.go", -1, "https://github.com/acme/api/blob/abc123/src/main.go"},
	} {
		if got := c.BrowseURL("acme", "api", tc.path, "abc123", tc.line); got != tc.want {
			t.Errorf("BrowseURL(%q, %d) = %q, want %q", tc.path, tc.line, got, tc.want)
		}
	}
}

func TestIdentity(t *testing.T) {
	c := newClient(t, "https://github.com", "s3cret")
	if c.BotUsername() != fakes.BotUser {
		t.Errorf("BotUsername = %q", c.BotUsername())
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(fakes.BotUser+":s3cret"))
	if got := c.GitAuthHeader(); got != want {
		t.Errorf("GitAuthHeader = %q, want %q", got, want)
	}
}

// The bot's refused requests are failures, those on a caller's token are not.
func TestWithTokenRefusalNotReported(t *testing.T) {
	_, c := newStub(t, reply(403, `{}`))
	var got []forge.Failure
	c.OnFailure(func(_ context.Context, f forge.Failure) { got = append(got, f) })
	if err := c.WithToken("admin-token").DeleteHook(t.Context(), "acme", "api", 1); forge.Status(err) != http.StatusForbidden {
		t.Fatalf("DeleteHook on the admin's token = %v, want the 403", err)
	}
	if len(got) != 0 {
		t.Errorf("failures = %+v, want none for the caller's token", got)
	}
	if err := c.GetProject(t.Context(), "acme"); forge.Status(err) != http.StatusForbidden {
		t.Fatalf("GetProject = %v, want the 403", err)
	}
	if len(got) != 1 || got[0].Status != http.StatusForbidden {
		t.Errorf("failures = %+v, want the bot's 403", got)
	}
}

func TestRequestHeaders(t *testing.T) {
	s, c := newStub(t, reply(200, `{}`))
	if err := c.GetProject(t.Context(), "acme"); err != nil {
		t.Fatal(err)
	}
	if err := c.WithToken("admin-token").DeleteHook(t.Context(), "acme", "api", 1); err != nil {
		t.Fatal(err)
	}
	if err := c.GetProject(t.Context(), "acme"); err != nil {
		t.Fatal(err)
	}
	seen := s.requests()
	for i, token := range []string{"test-token", "admin-token", "test-token"} {
		h := seen[i].Header
		for key, want := range map[string]string{
			"Authorization":        "Bearer " + token,
			"Accept":               "application/vnd.github+json",
			"X-Github-Api-Version": "2022-11-28",
			"User-Agent":           "maloney",
			"Content-Type":         "",
		} {
			if got := h.Get(key); got != want {
				t.Errorf("request %d: %s = %q, want %q", i, key, got, want)
			}
		}
	}
}

func TestPathsAreEscaped(t *testing.T) {
	s, c := newStub(t, reply(200, `{"object":{"sha":"abc"}}`))
	if _, _, err := c.BranchHead(t.Context(), "a/b", "r?1", "feature/x #1"); err != nil {
		t.Fatal(err)
	}
	if got := s.requests()[0].Raw; got != "/api/v3/repos/a%2Fb/r%3F1/git/ref/heads/feature/x%20%231" {
		t.Errorf("path = %s", got)
	}
}

func TestStatusError(t *testing.T) {
	_, c := newStub(t, reply(http.StatusForbidden, "  denied\xff"+strings.Repeat("x", 3*errBodyLimit)))
	_, err := c.RepoInfo(t.Context(), "P", "r")
	var se *forge.StatusError
	if !errors.As(err, &se) || se.Status != http.StatusForbidden {
		t.Fatalf("err = %v, want a 403", err)
	}
	if !strings.HasPrefix(err.Error(), "GET /repos/P/r: HTTP 403: denied�x") || len(se.Body) > errBodyLimit+3 {
		t.Errorf("message = %.60q, body %d bytes", err.Error(), len(se.Body))
	}
	if strings.Contains(err.Error(), "test-token") {
		t.Error("error carries the token")
	}
}

func TestOtherFailures(t *testing.T) {
	s, c := newStub(t, reply(200, `not json`))
	if _, err := c.DefaultBranch(t.Context(), "P", "r"); err == nil || forge.Status(err) != 0 {
		t.Errorf("err = %v, want a decode error", err)
	}
	if err := c.do(t.Context(), http.MethodPost, "/x", nil, func() {}, nil); err == nil {
		t.Error("an unencodable body must fail")
	}
	if n := len(s.requests()); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
	s.srv.Close()
	if _, err := c.RepoInfo(t.Context(), "P", "r"); err == nil || forge.Status(err) != 0 {
		t.Errorf("err = %v, want a transport error", err)
	}
}

// No redirect is followed. On a repo's path a permanent one or its like is
// the repo renamed or transferred: gone under this name, a 404.
func TestRedirectsAreNotFollowed(t *testing.T) {
	for _, tc := range []struct {
		path       string
		sent, want int
	}{
		{"/repos/P/r", 301, 404},
		{"/repos/P/r/hooks", 307, 404},
		{"/repos/P/r/pulls/1", 308, 404},
		{"/repos/P/r", 302, 302},
		{"/users/P", 301, 301},
	} {
		s, c := newStub(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/api/v3/repositories/1")
			w.WriteHeader(tc.sent)
			_, _ = w.Write([]byte(`{"message":"Moved Permanently","url":"/api/v3/repositories/1"}`))
		})
		err := c.do(t.Context(), http.MethodGet, tc.path, nil, nil, nil)
		if forge.Status(err) != tc.want {
			t.Errorf("%s: a %d = %v, want status %d", tc.path, tc.sent, err, tc.want)
		}
		if tc.want == http.StatusNotFound && (!strings.Contains(err.Error(), "the repository moved") ||
			!strings.Contains(err.Error(), strconv.Itoa(tc.sent)) || strings.Contains(err.Error(), "repositories/1")) {
			t.Errorf("%s: a %d reads %q", tc.path, tc.sent, err)
		}
		if n := len(s.requests()); n != 1 {
			t.Errorf("%s: %d requests, want 1", tc.path, n)
		}
	}
}

func TestNextLink(t *testing.T) {
	for link, want := range map[string]string{
		"":                             "",
		`<https://x/a?page=2>`:         "",
		`<https://x/a?page=2`:          "",
		`<https://x/a>; rel="prev"`:    "",
		`<https://x/a?p=2>;rel="next"`: "https://x/a?p=2",
		`<https://x/a?p=1>; rel="prev", <https://x/a?p=3&q=a,b>; rel="next", <https://x/a?p=9>; rel="last"`: "https://x/a?p=3&q=a,b",
		`<https://x/a?p=9>; rel="last", <https://x/a?p=3>; rel="next"`:                                      "https://x/a?p=3",
	} {
		if got := nextLink(http.Header{"Link": {link}}); got != want {
			t.Errorf("nextLink(%s) = %q, want %q", link, got, want)
		}
	}
}

// GitHub names the next page by repository id, on its own host: the token
// stays on the path and host asked for.
func TestPagesStayOnThePathAskedFor(t *testing.T) {
	s, c := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "" {
			w.Header().Set("Link", `<https://elsewhere.invalid/repositories/1/hooks?per_page=100&page=2>; rel="next"`)
		}
		reply(200, `[{"id":1}]`)(w, r)
	})
	hooks, err := c.Hooks(t.Context(), "P", "r")
	if err != nil || len(hooks) != 2 {
		t.Fatalf("hooks = %v, %v; want one per page", hooks, err)
	}
	seen := s.requests()
	if len(seen) != 2 || seen[0].Query.Get("per_page") != "100" || seen[1].Raw != "/api/v3/repos/P/r/hooks" ||
		seen[1].Query.Get("page") != "2" {
		t.Errorf("requests = %+v", seen)
	}
}

func TestARepeatedPageIsAnError(t *testing.T) {
	s, c := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://x/y?per_page=100&page=2>; rel="next"`)
		reply(200, `[]`)(w, r)
	})
	if _, err := c.Hooks(t.Context(), "P", "r"); err == nil {
		t.Error("want an error")
	}
	if n := len(s.requests()); n != 2 {
		t.Errorf("%d requests, want 2", n)
	}
}

// Every line logged about a team's account carries team=, never the token.
func TestLogLinesCarryTheTeam(t *testing.T) {
	s, _ := newStub(t, reply(201, `{}`))
	var buf bytes.Buffer
	c, err := New("plat", config.Forge{BaseURL: s.srv.URL, Token: "test-token"}, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CreateBranch(t.Context(), "P", "r", "scan", "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	if !strings.Contains(line, "team=plat") || !strings.Contains(line, "at=0123456789\n") || strings.Contains(line, "test-token") {
		t.Errorf("log line = %q", line)
	}
}

// A body that stops mid-way without closing must not hold the scan.
func TestStalledBodyGivesUp(t *testing.T) {
	blocked := make(chan struct{})
	defer close(blocked)
	_, c := newStub(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"default_branch": "ma`)
		w.(http.Flusher).Flush()
		<-blocked
	})
	c.idleTimeout = 100 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		_, err := c.DefaultBranch(context.Background(), "P", "r")
		done <- err
	}()
	if err := waittest.Recv(t, "the read giving up on a silent body", done); !errors.Is(err, ErrBodyIdle) {
		t.Fatalf("err = %v, want ErrBodyIdle", err)
	}
}

// The bound re-arms on every byte: a trickling body completes past it.
func TestTricklingBodyCompletes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		b := newIdleBody(pr, 2*time.Second)
		go func() {
			for range 6 {
				_, _ = io.WriteString(pw, "x")
				time.Sleep(time.Second)
			}
			_ = pw.Close()
		}()
		got, err := io.ReadAll(b)
		if err != nil || string(got) != "xxxxxx" {
			t.Fatalf("got %q, %v; want the whole body", got, err)
		}
		_ = b.Close()
	})
}
