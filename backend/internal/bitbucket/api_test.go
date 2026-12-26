package bitbucket

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/trick77/maloney/internal/forge"
)

// These pin the endpoint shapes the scan assumes of Bitbucket DC (see the
// note at the top of api.go): method, path, query, body, decoding.

func wantCall(t *testing.T, got recorded, method, path string) {
	t.Helper()
	if got.Method != method || got.Path != path {
		t.Errorf("request = %s %s, want %s %s", got.Method, got.Path, method, path)
	}
}

func wantQuery(t *testing.T, got recorded, key, value string) {
	t.Helper()
	if v := got.Query.Get(key); v != value {
		t.Errorf("query %s = %q, want %q (all: %v)", key, v, value, got.Query)
	}
}

// Every endpoint escapes the key and slug as one path segment each: `X/../PAY`
// reaches Bitbucket as `X%2F..%2FPAY` and cannot resolve to project PAY.
// Branch names travel in the query or the body, never the path.
func TestPathsEscapeKeyAndSlug(t *testing.T) {
	const key, slug = "X/../PAY", "a?b#c"
	const repo = "/projects/X%2F..%2FPAY/repos/a%3Fb%23c"
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		call func(c *Client)
		want string
	}{
		{"ListProjectRepos", func(c *Client) { _, _ = c.ListProjectRepos(ctx, key) }, "/rest/api/1.0/projects/X%2F..%2FPAY/repos"},
		{"RepoInfo", func(c *Client) { _, _ = c.RepoInfo(ctx, key, slug) }, "/rest/api/1.0" + repo},
		{"DefaultBranch", func(c *Client) { _, _ = c.DefaultBranch(ctx, key, slug) }, "/rest/api/1.0" + repo + "/default-branch"},
		{"BranchHead", func(c *Client) { _, _, _ = c.BranchHead(ctx, key, slug, "feat/x") }, "/rest/api/1.0" + repo + "/branches"},
		{"ChangedPaths", func(c *Client) { _, _ = c.ChangedPaths(ctx, key, slug, "a", "b") },
			"/rest/api/1.0" + repo + "/compare/changes"},
		{"CreateBranch", func(c *Client) { _ = c.CreateBranch(ctx, key, slug, "feat/x", "abc") }, "/rest/api/1.0" + repo + "/branches"},
		{"DeleteBranch", func(c *Client) { _ = c.DeleteBranch(ctx, key, slug, "feat/x") }, "/rest/branch-utils/1.0" + repo + "/branches"},
		{"EditFile", func(c *Client) { _, _ = c.EditFile(ctx, key, slug, "feat/x", "dir/a b?.md", "", "m", nil) },
			"/rest/api/1.0" + repo + "/browse/dir/a%20b%3F.md"},
		{"DefaultReviewers", func(c *Client) { _, _ = c.DefaultReviewers(ctx, key, slug, 1, "feat/x", "main") },
			"/rest/default-reviewers/1.0" + repo + "/reviewers"},
		{"CreatePR", func(c *Client) {
			_, _ = c.CreatePR(ctx, key, slug, forge.NewPR{FromBranch: "feat/x", ToBranch: "main"})
		},
			"/rest/api/1.0" + repo + "/pull-requests"},
		{"PRState", func(c *Client) { _, _ = c.PRState(ctx, key, slug, 7) }, "/rest/api/1.0" + repo + "/pull-requests/7"},
		{"PRByBranch", func(c *Client) { _, _, _, _ = c.PRByBranch(ctx, key, slug, "feat/x") }, "/rest/api/1.0" + repo + "/pull-requests"},
		{"PostPRComment", func(c *Client) { _, _, _ = c.PostPRComment(ctx, key, slug, 7, "t") },
			"/rest/api/1.0" + repo + "/pull-requests/7/comments"},
		{"ReplyToComment", func(c *Client) { _, _ = c.ReplyToComment(ctx, key, slug, 7, 3, "t") },
			"/rest/api/1.0" + repo + "/pull-requests/7/comments"},
		{"FetchPRComment", func(c *Client) { _, _ = c.FetchPRComment(ctx, key, slug, 7, 3) },
			"/rest/api/1.0" + repo + "/pull-requests/7/comments/3"},
		{"GetProject", func(c *Client) { _ = c.GetProject(ctx, key) }, "/rest/api/1.0/projects/X%2F..%2FPAY"},
		{"ListWebhooks", func(c *Client) { _, _ = c.ListWebhooks(ctx, key, slug) }, "/rest/api/1.0" + repo + "/webhooks"},
		{"CreateWebhook", func(c *Client) { _, _ = c.CreateWebhook(ctx, key, slug, Webhook{}) }, "/rest/api/1.0" + repo + "/webhooks"},
		{"UpdateWebhook", func(c *Client) { _, _ = c.UpdateWebhook(ctx, key, slug, 5, Webhook{}) }, "/rest/api/1.0" + repo + "/webhooks/5"},
		{"DeleteWebhook", func(c *Client) { _ = c.DeleteWebhook(ctx, key, slug, 5) }, "/rest/api/1.0" + repo + "/webhooks/5"},
		{"GrantUserPermission", func(c *Client) { _ = c.GrantUserPermission(ctx, key, slug, "bot", "REPO_WRITE") },
			"/rest/api/1.0" + repo + "/permissions/users"},
		{"UserPermissionOn", func(c *Client) { _, _ = c.UserPermissionOn(ctx, key, slug, "bot") },
			"/rest/api/1.0" + repo + "/permissions/users"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newFake(t, jsonReply(200, `{"values":[],"isLastPage":true}`))
			tc.call(c)
			if got := f.at(0).Raw; got != tc.want {
				t.Errorf("path = %s, want %s", got, tc.want)
			}
		})
	}
}

// --- repositories and branches ----------------------------------------------

func TestListProjectReposPagesAndFlagsArchived(t *testing.T) {
	f, c := newFake(t, replies(
		`{"values":[{"id":1,"slug":"api","project":{"key":"PROJ"},"archived":false,`+
			`"links":{"clone":[{"href":"https://bot-user@bb.example/scm/proj/api.git","name":"http"}]}}],`+
			`"isLastPage":false,"nextPageStart":1}`,
		`{"values":[{"id":2,"slug":"old","project":{"key":"PROJ"},"archived":true}],"isLastPage":true}`,
	))
	got, err := c.ListProjectRepos(context.Background(), "PROJ")
	if err != nil {
		t.Fatal(err)
	}
	want := []forge.Repo{
		{ID: 1, Slug: "api", Project: "PROJ", CloneURL: "https://bb.example/scm/proj/api.git"},
		{ID: 2, Slug: "old", Project: "PROJ", Archived: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("repos = %+v, want %+v", got, want)
	}
	if f.calls() != 2 {
		t.Fatalf("calls = %d, want 2 pages", f.calls())
	}
	for i, start := range []string{"0", "1"} {
		wantCall(t, f.at(i), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos")
		wantQuery(t, f.at(i), "archived", "ALL")
		wantQuery(t, f.at(i), "start", start)
	}
}

func TestRepoInfo(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"id":7,"slug":"api","project":{"key":"PROJ"},"archived":true}`))
	got, err := c.RepoInfo(context.Background(), "PROJ", "api")
	if err != nil {
		t.Fatal(err)
	}
	if got != (forge.Repo{ID: 7, Slug: "api", Project: "PROJ", Archived: true}) {
		t.Errorf("repo = %+v", got)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/api")
}

// The clone URL is the one Bitbucket names, never built from the base, and
// the account name in the link never rides along: auth is a header.
func TestCloneURLTakesTheHTTPCloneLink(t *testing.T) {
	routes := map[string]string{
		"/rest/api/1.0/projects/P/repos/r": `{"links":{"clone":[` +
			`{"href":"ssh://git@bb.example:7999/p/r.git","name":"ssh"},` +
			`{"href":"https://bot-user@bb.example/bitbucket/scm/p/r.git","name":"http"}]}}`,
		"/rest/api/1.0/projects/P/repos/noclone": `{"links":{"clone":[{"href":"ssh://x","name":"ssh"}]}}`,
		"/rest/api/1.0/projects/P/repos/badlink": `{"links":{"clone":[{"href":"http://[::1","name":"http"}]}}`,
	}
	_, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		jsonReply(200, body)(w, r)
	})
	got, err := c.CloneURL(context.Background(), "P", "r")
	if err != nil || got != "https://bb.example/bitbucket/scm/p/r.git" {
		t.Fatalf("CloneURL = %q, %v", got, err)
	}
	for _, repo := range []string{"noclone", "badlink"} {
		if _, err := c.CloneURL(context.Background(), "P", repo); !errors.Is(err, forge.ErrNoHTTPClone) {
			t.Errorf("%s: err = %v, want ErrNoHTTPClone", repo, err)
		}
	}
	if _, err := c.CloneURL(context.Background(), "P", "gone"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("gone: err = %v, want the 404", err)
	}
}

func TestDefaultBranch(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"id":"refs/heads/main","displayId":"main","type":"BRANCH"}`))
	ref, err := c.DefaultBranch(context.Background(), "PROJ", "r")
	if err != nil || ref != "refs/heads/main" {
		t.Fatalf("ref = %q, err = %v", ref, err)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/r/default-branch")
}

func TestDefaultBranchWithoutIDFails(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{}`))
	if _, err := c.DefaultBranch(context.Background(), "PROJ", "r"); err == nil {
		t.Error("a default branch without an id must fail")
	}
}

// filterText is a substring match: a sibling whose name starts the same is
// listed first and must not count.
func TestBranchHeadExactMatch(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"values":[
		{"id":"refs/heads/scan-2","displayId":"scan-2","latestCommit":"bbb"},
		{"id":"refs/heads/scan","displayId":"scan","latestCommit":"aaa"}],"isLastPage":false,"nextPageStart":2}`))
	commit, found, err := c.BranchHead(context.Background(), "PROJ", "api", "scan")
	if err != nil || !found || commit != "aaa" {
		t.Errorf("head = %q found=%v err=%v, want aaa", commit, found, err)
	}
	if f.calls() != 1 {
		t.Errorf("calls = %d, want 1: no page past the match", f.calls())
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/api/branches")
	wantQuery(t, f.last(), "filterText", "scan")
}

func TestBranchHeadNotFound(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{"values":[{"displayId":"scan-2","latestCommit":"bbb"}],"isLastPage":true}`))
	commit, found, err := c.BranchHead(context.Background(), "PROJ", "api", "scan")
	if err != nil || found || commit != "" {
		t.Errorf("head = %q found=%v err=%v, want not found and no error", commit, found, err)
	}
}

// The changes are asked both ways, every page of each: a moved file's
// source path counts, and a path both answers name comes back once.
func TestChangedPaths(t *testing.T) {
	f, c := newFake(t, replies(
		`{"values":[{"path":{"toString":".maloney/a.md"},"type":"ADD"}],"isLastPage":false,"nextPageStart":1}`,
		`{"values":[{"path":{"toString":"docs/b.md"},"srcPath":{"toString":"src/b.md"},"type":"MOVE"}],"isLastPage":true}`,
		`{"values":[{"path":{"toString":".maloney/a.md"},"type":"DELETE"}],"isLastPage":true}`,
	))
	got, err := c.ChangedPaths(context.Background(), "PROJ", "r", "head", "scan")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".maloney/a.md", "docs/b.md", "src/b.md"}; !reflect.DeepEqual(got, want) {
		t.Errorf("paths = %v, want %v", got, want)
	}
	if f.calls() != 3 {
		t.Fatalf("calls = %d, want 2 pages one way and 1 the other", f.calls())
	}
	for i, q := range []struct{ from, to, start string }{{"head", "scan", "0"}, {"head", "scan", "1"}, {"scan", "head", "0"}} {
		wantCall(t, f.at(i), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/r/compare/changes")
		wantQuery(t, f.at(i), "from", q.from)
		wantQuery(t, f.at(i), "to", q.to)
		wantQuery(t, f.at(i), "start", q.start)
	}
}

// A change without a path (an answer in another shape) is an error, never
// read as no change.
func TestChangedPathsUnnamedChange(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{"values":[{"type":"MODIFY"}],"isLastPage":true}`))
	if paths, err := c.ChangedPaths(context.Background(), "PROJ", "r", "a", "b"); err == nil {
		t.Errorf("ChangedPaths = %v, want an error", paths)
	}
}

func TestCreateBranch(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"id":"refs/heads/scan","displayId":"scan"}`))
	if err := c.CreateBranch(context.Background(), "PROJ", "api", "scan", "abc123"); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodPost, "/rest/api/1.0/projects/PROJ/repos/api/branches")
	if want := map[string]any{"name": "scan", "startPoint": "abc123"}; !reflect.DeepEqual(f.last().Body, want) {
		t.Errorf("body = %v, want %v", f.last().Body, want)
	}
}

func TestDeleteBranch(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if err := c.DeleteBranch(context.Background(), "PROJ", "api", "scan"); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodDelete, "/rest/branch-utils/1.0/projects/PROJ/repos/api/branches")
	if want := map[string]any{"name": "refs/heads/scan", "dryRun": false}; !reflect.DeepEqual(f.last().Body, want) {
		t.Errorf("body = %v, want %v", f.last().Body, want)
	}
	if ct := f.last().Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
}

// --- edit file ------------------------------------------------------------------

// edited is what the edit-file endpoint was sent: the request and the
// multipart fields, the file's bytes under "content".
type edited struct {
	mu     sync.Mutex
	method string
	path   string
	header http.Header
	fields map[string]string
}

func (e *edited) snapshot() (string, string, http.Header, map[string]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.method, e.path, e.header, e.fields
}

// editServer answers the edit-file endpoint with status and body and keeps
// what it was sent.
func editServer(t *testing.T, status int, body string) (*Client, *edited) {
	t.Helper()
	got := &edited{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fields := map[string]string{}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("not multipart: %v", err)
		} else {
			for k, v := range r.MultipartForm.Value {
				fields[k] = v[0]
			}
			if fh := r.MultipartForm.File["content"]; len(fh) == 1 {
				f, _ := fh[0].Open()
				b, _ := io.ReadAll(f)
				fields["content"] = string(b)
			}
		}
		got.mu.Lock()
		got.method, got.path, got.header, got.fields = r.Method, r.URL.Path, r.Header.Clone(), fields
		got.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c, err := New("plat", testConfig(srv.URL), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return c, got
}

func TestEditFile(t *testing.T) {
	c, got := editServer(t, 200, `{"id":"abc123","displayId":"abc123"}`)
	content := "a\r\n\xef\xbb\xbfb — c\n"
	sha, err := c.EditFile(context.Background(), "PROJ", "repo", "feature/x", "src/a b.go", "src1", "fix it\n\nlink", []byte(content))
	if err != nil || sha != "abc123" {
		t.Fatalf("sha %q, err %v", sha, err)
	}
	method, path, header, fields := got.snapshot()
	if method != http.MethodPut || path != "/rest/api/1.0/projects/PROJ/repos/repo/browse/src/a b.go" {
		t.Errorf("%s %s", method, path)
	}
	if header.Get("X-Atlassian-Token") != "no-check" || header.Get("Authorization") != "Bearer test-token" {
		t.Errorf("headers = %v", header)
	}
	want := map[string]string{"branch": "feature/x", "sourceCommitId": "src1", "message": "fix it\n\nlink", "content": content}
	for k, v := range want {
		if fields[k] != v {
			t.Errorf("%s = %q, want %q (byte for byte)", k, fields[k], v)
		}
	}
}

// No source commit is a new file: the field is not sent at all, not sent
// empty. With one it still goes out.
func TestEditFileSourceCommitOnlyWhenSet(t *testing.T) {
	for _, tc := range []struct {
		src     string
		present bool
	}{{"", false}, {"src1", true}} {
		c, got := editServer(t, 200, `{"id":"abc123"}`)
		if _, err := c.EditFile(context.Background(), "P", "r", "b", "new.md", tc.src, "m", []byte("x")); err != nil {
			t.Fatal(err)
		}
		_, _, _, fields := got.snapshot()
		src, ok := fields["sourceCommitId"]
		if ok != tc.present || (ok && src != tc.src) {
			t.Errorf("src %q: sourceCommitId = %q present=%v, want present=%v", tc.src, src, ok, tc.present)
		}
		if fields["branch"] != "b" || fields["message"] != "m" || fields["content"] != "x" {
			t.Errorf("src %q: fields = %v", tc.src, fields)
		}
	}
}

func TestEditFileRefusals(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   int
	}{
		{409, `{"errors":[{"message":"no"}]}`, 409},
		{200, `{}`, 0},       // no commit id
		{200, `not json`, 0}, // undecodable
	} {
		c, _ := editServer(t, tc.status, tc.body)
		_, err := c.EditFile(context.Background(), "P", "r", "b", "a.go", "s", "m", []byte("x"))
		if err == nil || forge.Status(err) != tc.want {
			t.Errorf("%d %s: err = %v, want a failure with status %d", tc.status, tc.body, err, tc.want)
		}
	}
	c, _ := editServer(t, 200, `{"id":"x"}`)
	c.base.Host = "127.0.0.1:1" // nothing listens there
	if _, err := c.EditFile(context.Background(), "P", "r", "b", "a.go", "s", "m", []byte("x")); err == nil {
		t.Error("a transport failure must fail")
	}
}

// --- pull requests ------------------------------------------------------------

func TestDefaultReviewersDropsInactive(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `[
		{"name":"alice","active":true},
		{"name":"bob","active":false},
		{"name":"","active":true},
		{"name":"carol"}]`))
	got, err := c.DefaultReviewers(context.Background(), "PROJ", "api", 42, "scan", "main")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"alice", "carol"}; !reflect.DeepEqual(got, want) {
		t.Errorf("reviewers = %v, want %v", got, want)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/default-reviewers/1.0/projects/PROJ/repos/api/reviewers")
	for k, v := range map[string]string{
		"sourceRepoId": "42", "targetRepoId": "42",
		"sourceRefId": "refs/heads/scan", "targetRefId": "refs/heads/main",
	} {
		wantQuery(t, f.last(), k, v)
	}
}

func TestCreatePR(t *testing.T) {
	ref := func(branch string) map[string]any {
		return map[string]any{
			"id":         "refs/heads/" + branch,
			"repository": map[string]any{"slug": "api", "project": map[string]any{"key": "PROJ"}},
		}
	}
	t.Run("with reviewers", func(t *testing.T) {
		f, c := newFake(t, jsonReply(201, `{"id":12,"state":"OPEN"}`))
		id, err := c.CreatePR(context.Background(), "PROJ", "api", forge.NewPR{
			Title: "t", Description: "d", FromBranch: "scan", ToBranch: "main", Reviewers: []string{"alice", "carol"},
		})
		if err != nil || id != 12 {
			t.Fatalf("id = %d, err %v", id, err)
		}
		wantCall(t, f.last(), http.MethodPost, "/rest/api/1.0/projects/PROJ/repos/api/pull-requests")
		want := map[string]any{
			"title": "t", "description": "d", "fromRef": ref("scan"), "toRef": ref("main"),
			"reviewers": []any{
				map[string]any{"user": map[string]any{"name": "alice"}},
				map[string]any{"user": map[string]any{"name": "carol"}},
			},
		}
		if !reflect.DeepEqual(f.last().Body, want) {
			got, _ := json.Marshal(f.last().Body)
			t.Errorf("body = %s", got)
		}
	})
	t.Run("without reviewers", func(t *testing.T) {
		f, c := newFake(t, jsonReply(201, `{"id":13}`))
		if _, err := c.CreatePR(context.Background(), "PROJ", "api", forge.NewPR{Title: "t", FromBranch: "scan", ToBranch: "main"}); err != nil {
			t.Fatal(err)
		}
		if r, ok := f.last().Body["reviewers"]; ok {
			t.Errorf("reviewers = %v, want no key", r)
		}
	})
	t.Run("no id", func(t *testing.T) {
		_, c := newFake(t, jsonReply(201, `{}`))
		if _, err := c.CreatePR(context.Background(), "PROJ", "api", forge.NewPR{Title: "t", FromBranch: "scan", ToBranch: "main"}); err == nil {
			t.Error("an answer without a PR id must fail")
		}
	})
}

func TestPRState(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"id":12,"state":"MERGED"}`))
	state, err := c.PRState(context.Background(), "PROJ", "api", 12)
	if err != nil || state != "MERGED" {
		t.Errorf("state = %q, err %v", state, err)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/api/pull-requests/12")
}

func TestPRByBranch(t *testing.T) {
	t.Run("found", func(t *testing.T) {
		f, c := newFake(t, jsonReply(200, `{"values":[{"id":9,"state":"DECLINED"},{"id":3,"state":"MERGED"}],"isLastPage":false}`))
		id, state, found, err := c.PRByBranch(context.Background(), "PROJ", "api", "scan")
		if err != nil || !found || id != 9 || state != "DECLINED" {
			t.Errorf("= %d %q found=%v err=%v, want the first (newest)", id, state, found, err)
		}
		wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/api/pull-requests")
		for k, v := range map[string]string{"at": "refs/heads/scan", "direction": "OUTGOING", "state": "ALL", "limit": "1"} {
			wantQuery(t, f.last(), k, v)
		}
	})
	t.Run("none", func(t *testing.T) {
		_, c := newFake(t, jsonReply(200, `{"values":[],"isLastPage":true}`))
		id, state, found, err := c.PRByBranch(context.Background(), "PROJ", "api", "scan")
		if err != nil || found || id != 0 || state != "" {
			t.Errorf("= %d %q found=%v err=%v, want none", id, state, found, err)
		}
	})
}

// --- comments -------------------------------------------------------------------

func TestPostPRComment(t *testing.T) {
	f, c := newFake(t, jsonReply(201, `{"id":2,"version":3}`))
	id, version, err := c.PostPRComment(context.Background(), "PROJ", "r", 1, "Scan report")
	if err != nil {
		t.Fatal(err)
	}
	if id != 2 || version != 3 {
		t.Errorf("id, version = %d, %d, want 2, 3", id, version)
	}
	wantCall(t, f.last(), http.MethodPost, "/rest/api/1.0/projects/PROJ/repos/r/pull-requests/1/comments")
	if want := map[string]any{"text": "Scan report"}; !reflect.DeepEqual(f.last().Body, want) {
		t.Errorf("body = %v, want %v: no anchor, no parent", f.last().Body, want)
	}
}

func TestReplyToComment(t *testing.T) {
	f, c := newFake(t, jsonReply(201, `{"id":5}`))
	id, err := c.ReplyToComment(context.Background(), "PROJ", "r", 1, 42, "Muted")
	if err != nil {
		t.Fatal(err)
	}
	if id != 5 {
		t.Errorf("id = %d, want 5: the reply's own id, for a reply under it", id)
	}
	wantCall(t, f.last(), http.MethodPost, "/rest/api/1.0/projects/PROJ/repos/r/pull-requests/1/comments")
	parent, _ := f.last().Body["parent"].(map[string]any)
	if parent["id"] != float64(42) {
		t.Errorf("parent = %v, want id 42", parent)
	}
	if f.last().Body["text"] != "Muted" {
		t.Errorf("text = %v", f.last().Body["text"])
	}
}

// Bitbucket refuses a reply in a resolved thread with a 400 the caller can
// tell apart.
func TestReplyToResolvedThread(t *testing.T) {
	_, c := newFake(t, jsonReply(400, `{"errors":[{"message":"Reply cannot be made to resolved thread."}]}`))
	_, err := c.ReplyToComment(context.Background(), "PROJ", "r", 1, 42, "x")
	if !errors.Is(err, forge.ErrThreadResolved) || forge.Status(err) != http.StatusBadRequest {
		t.Errorf("err = %v, want ErrThreadResolved over the 400", err)
	}

	_, c = newFake(t, jsonReply(400, `{"errors":[{"message":"bad"}]}`))
	_, err = c.ReplyToComment(context.Background(), "PROJ", "r", 1, 42, "x")
	if errors.Is(err, forge.ErrThreadResolved) || forge.Status(err) != http.StatusBadRequest {
		t.Errorf("err = %v, want a plain 400", err)
	}
}

func TestAcceptAccessAsksNothing(t *testing.T) {
	f, c := newFake(t, jsonReply(500, `{}`))
	if err := c.AcceptAccess(context.Background(), "PROJ", "r"); err != nil || f.calls() != 0 {
		t.Errorf("AcceptAccess = %v after %d requests, want nil after none", err, f.calls())
	}
}

func TestFetchPRComment(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"id":43,"version":7,"text":"why 3?","threadResolved":true,`+
		`"author":{"name":"pmuster","displayName":"Muster Peter (PMU)"}}`))
	got, err := c.FetchPRComment(context.Background(), "PROJ", "r", 1, 43)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 43 || got.Version != 7 || got.Text != "why 3?" || !got.ThreadResolved {
		t.Errorf("comment = %+v", got)
	}
	if got.Author.Name != "pmuster" || got.Author.DisplayName != "Muster Peter (PMU)" {
		t.Errorf("author = %+v", got.Author)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/r/pull-requests/1/comments/43")
}

// Every refusal reaches the caller as a StatusError, for Status.
func TestCallsSurfaceStatus(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Client) error{
		"ListProjectRepos": func(c *Client) error { _, err := c.ListProjectRepos(ctx, "P"); return err },
		"RepoInfo":         func(c *Client) error { _, err := c.RepoInfo(ctx, "P", "r"); return err },
		"DefaultBranch":    func(c *Client) error { _, err := c.DefaultBranch(ctx, "P", "r"); return err },
		"BranchHead":       func(c *Client) error { _, _, err := c.BranchHead(ctx, "P", "r", "b"); return err },
		"ChangedPaths":     func(c *Client) error { _, err := c.ChangedPaths(ctx, "P", "r", "a", "b"); return err },
		"CreateBranch":     func(c *Client) error { return c.CreateBranch(ctx, "P", "r", "b", "s") },
		"DeleteBranch":     func(c *Client) error { return c.DeleteBranch(ctx, "P", "r", "b") },
		"DefaultReviewers": func(c *Client) error {
			_, err := c.DefaultReviewers(ctx, "P", "r", 1, "b", "main")
			return err
		},
		"CreatePR": func(c *Client) error {
			_, err := c.CreatePR(ctx, "P", "r", forge.NewPR{FromBranch: "b", ToBranch: "main"})
			return err
		},
		"PRState":        func(c *Client) error { _, err := c.PRState(ctx, "P", "r", 1); return err },
		"PRByBranch":     func(c *Client) error { _, _, _, err := c.PRByBranch(ctx, "P", "r", "b"); return err },
		"PostPRComment":  func(c *Client) error { _, _, err := c.PostPRComment(ctx, "P", "r", 1, "x"); return err },
		"ReplyToComment": func(c *Client) error { _, err := c.ReplyToComment(ctx, "P", "r", 1, 2, "x"); return err },
		"FetchPRComment": func(c *Client) error { _, err := c.FetchPRComment(ctx, "P", "r", 1, 2); return err },
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict} {
		_, c := newFake(t, jsonReply(status, `{"errors":[{"message":"no"}]}`))
		for name, call := range calls {
			if err := call(c); forge.Status(err) != status {
				t.Errorf("%s on %d: err = %v", name, status, err)
			}
		}
	}
}
