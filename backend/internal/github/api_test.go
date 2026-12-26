package github

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

const marker = forge.MarkerDir + "security-scan-1.md"

// openPR opens a PR from a new branch holding the marker file.
func (e *env) openPR(t *testing.T, branch string) int {
	t.Helper()
	ctx := t.Context()
	head, found, err := e.bot.BranchHead(ctx, owner, repo, "main")
	if err != nil || !found {
		t.Fatalf("main = %v, %v", found, err)
	}
	if err := e.bot.CreateBranch(ctx, owner, repo, branch, head); err != nil {
		t.Fatal(err)
	}
	if _, err := e.bot.EditFile(ctx, owner, repo, branch, marker, "", "marker", []byte("scan "+branch+"\n")); err != nil {
		t.Fatal(err)
	}
	id, err := e.bot.CreatePR(ctx, owner, repo, forge.NewPR{Title: "t", Description: "d", FromBranch: branch,
		ToBranch: "main", Reviewers: []string{"ignored"}})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestProjectAndRepo(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if err := e.bot.GetProject(ctx, owner); err != nil {
		t.Error(err)
	}
	if err := e.bot.GetProject(ctx, "NOPE"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("err = %v, want a 404", err)
	}
	if err := e.client(t, "wrong").GetProject(ctx, owner); forge.Status(err) != http.StatusUnauthorized {
		t.Errorf("err = %v, want a 401", err)
	}
	got, err := e.bot.RepoInfo(ctx, owner, repo)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID == 0 {
		t.Error("no id")
	}
	got.ID = 0
	if want := (forge.Repo{Slug: repo, Project: owner, CloneURL: e.srv.URL + "/scm/shop/" + repo + ".git"}); got != want {
		t.Errorf("repo = %+v, want %+v", got, want)
	}
	if ref, err := e.bot.DefaultBranch(ctx, owner, repo); err != nil || ref != "refs/heads/main" {
		t.Errorf("default branch = %q, %v", ref, err)
	}
	if _, err := e.bot.DefaultBranch(ctx, owner, "nope"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("err = %v, want a 404", err)
	}
	for _, a := range []forge.Admin{e.bot, e.bot.WithToken(fakes.AdminToken)} {
		if _, err := a.ListProjectRepos(ctx, owner); !errors.Is(err, forge.ErrUnsupported) {
			t.Errorf("list = %v, want ErrUnsupported", err)
		}
	}
	if users, err := e.bot.DefaultReviewers(ctx, owner, repo, 1, "a", "b"); users != nil || err != nil {
		t.Errorf("reviewers = %v, %v", users, err)
	}
}

func TestArchivedRepo(t *testing.T) {
	_, c := newStub(t, reply(200, `{"id":5,"name":"r","owner":{"login":"P"},"archived":true}`))
	if got, err := c.RepoInfo(t.Context(), "p", "r"); err != nil || !got.Archived || got.Project != "P" {
		t.Errorf("repo = %+v, %v", got, err)
	}
	if _, err := c.DefaultBranch(t.Context(), "p", "r"); err == nil {
		t.Error("an answer without a default branch must fail")
	}
}

func TestBranches(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	main, found, err := e.bot.BranchHead(ctx, owner, repo, "main")
	if err != nil || !found || main != gittest.Git(t, e.bare(), "rev-parse", "main") {
		t.Fatalf("main = %q, %v, %v", main, found, err)
	}
	const branch = "maloney/security-scan-1"
	if _, found, err := e.bot.BranchHead(ctx, owner, repo, branch); err != nil || found {
		t.Errorf("missing branch = %v, %v", found, err)
	}
	if err := e.bot.DeleteBranch(ctx, owner, repo, branch); forge.Status(err) != http.StatusNotFound {
		t.Errorf("delete of a missing branch = %v, want a 404", err)
	}
	if err := e.bot.CreateBranch(ctx, owner, repo, branch, main); err != nil {
		t.Fatal(err)
	}
	if head, found, err := e.bot.BranchHead(ctx, owner, repo, branch); err != nil || !found || head != main {
		t.Errorf("branch = %q, %v, %v", head, found, err)
	}
	if err := e.bot.CreateBranch(ctx, owner, repo, branch, main); forge.Status(err) != http.StatusConflict {
		t.Errorf("second create = %v, want a 409", err)
	}
	if err := e.bot.CreateBranch(ctx, owner, repo, "x", strings.Repeat("1", 40)); forge.Status(err) != http.StatusUnprocessableEntity {
		t.Errorf("create at an unknown commit = %v, want a 422", err)
	}
	if err := e.bot.DeleteBranch(ctx, owner, repo, branch); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := e.bot.BranchHead(ctx, owner, repo, branch); found {
		t.Error("the branch is still there")
	}
}

func TestBranchHeadFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		status  int
		body    string
		wantErr bool
	}{
		"empty repository": {409, `{"message":"Git Repository is empty."}`, false},
		"other conflict":   {409, `{"message":"no"}`, true},
		"server error":     {500, `{}`, true},
		"no commit":        {200, `{}`, true},
	} {
		_, c := newStub(t, reply(tc.status, tc.body))
		if _, found, err := c.BranchHead(t.Context(), "P", "r", "main"); found || (err != nil) != tc.wantErr {
			t.Errorf("%s: found %v, err %v", name, found, err)
		}
	}
}

func TestChangedPaths(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	old := gittest.Git(t, e.bare(), "rev-parse", "main")
	head, err := e.f.Commit(owner, repo, "docs/new.md", []byte("x\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{old, head}, {head, old}} {
		got, err := e.bot.ChangedPaths(ctx, owner, repo, pair[0], pair[1])
		if err != nil || !slices.Equal(got, []string{"docs/new.md"}) {
			t.Errorf("changed = %v, %v", got, err)
		}
	}
	if got, err := e.bot.ChangedPaths(ctx, owner, repo, head, head); err != nil || len(got) != 0 {
		t.Errorf("same commit = %v, %v", got, err)
	}
	if _, err := e.bot.ChangedPaths(ctx, owner, repo, head, "0000000"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("err = %v, want a 404", err)
	}
}

// GitHub's own shape: a status and the renamed file's old name.
func TestChangedPathsByStatus(t *testing.T) {
	const back = `{"status":"ahead","files":[{"filename":"b.go","status":"modified"},` +
		`{"filename":"new.go","previous_filename":"old.go","status":"renamed"}]}`
	for status, tc := range map[string]struct {
		want  []string
		calls int
	}{
		"ahead":     {[]string{"a.go", "b.go"}, 1},
		"identical": {[]string{"a.go", "b.go"}, 1},
		"behind":    {[]string{"b.go", "new.go", "old.go"}, 2},
		"diverged":  {[]string{"a.go", "b.go", "new.go", "old.go"}, 2},
	} {
		s, c := newStub(t, routes(map[string]http.HandlerFunc{
			"GET /repos/P/r/compare/a...b": reply(200, `{"status":"`+status+`","files":[{"filename":"a.go"},{"filename":"b.go"}]}`),
			"GET /repos/P/r/compare/b...a": reply(200, back),
		}))
		got, err := c.ChangedPaths(t.Context(), "P", "r", "a", "b")
		if err != nil || !slices.Equal(got, tc.want) || len(s.requests()) != tc.calls {
			t.Errorf("%s: %v, %v in %d calls; want %v in %d", status, got, err, len(s.requests()), tc.want, tc.calls)
		}
	}
}

func TestChangedPathsNeverShortens(t *testing.T) {
	list := func(n int) string {
		files := make([]string, n)
		for i := range files {
			files[i] = fmt.Sprintf(`{"filename":"f%d"}`, i)
		}
		return strings.Join(files, ",")
	}
	for name, tc := range map[string]struct {
		forth, back string
		want        int // 0: an error
	}{
		"299 files":           {`{"status":"ahead","files":[` + list(299) + `]}`, "", 299},
		"300 files":           {`{"status":"ahead","files":[` + list(300) + `]}`, "", 0},
		"300 files back":      {`{"status":"behind","files":[]}`, `{"files":[` + list(300) + `]}`, 0},
		"no name":             {`{"status":"ahead","files":[{}]}`, "", 0},
		"rename from nowhere": {`{"status":"ahead","files":[{"filename":"a","status":"renamed"}]}`, "", 0},
	} {
		_, c := newStub(t, routes(map[string]http.HandlerFunc{
			"GET /repos/P/r/compare/a...b": reply(200, tc.forth),
			"GET /repos/P/r/compare/b...a": reply(200, tc.back),
		}))
		got, err := c.ChangedPaths(t.Context(), "P", "r", "a", "b")
		if len(got) != tc.want || (err != nil) != (tc.want == 0) {
			t.Errorf("%s: %d paths, %v", name, len(got), err)
		}
		if name == "300 files" && (err == nil || !strings.Contains(err.Error(), "cut")) {
			t.Errorf("err = %v, want it to say the list is cut", err)
		}
	}
}

func TestEditFileAddsAFile(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	main := gittest.Git(t, e.bare(), "rev-parse", "main")
	if err := e.bot.CreateBranch(ctx, owner, repo, "maloney/x", main); err != nil {
		t.Fatal(err)
	}
	commit, err := e.bot.EditFile(ctx, owner, repo, "maloney/x", ".maloney/a b.md", "", "add marker", []byte("one\n"))
	if err != nil || commit != gittest.Git(t, e.bare(), "rev-parse", "maloney/x") {
		t.Fatalf("commit = %q, %v", commit, err)
	}
	if got := gittest.Git(t, e.bare(), "show", "maloney/x:.maloney/a b.md"); got != "one" {
		t.Errorf("content = %q", got)
	}
	if got := gittest.Git(t, e.bare(), "log", "-1", "--format=%s", "maloney/x"); got != "add marker" {
		t.Errorf("message = %q", got)
	}
	if _, err := e.bot.EditFile(ctx, owner, repo, "gone", "f", "", "m", nil); forge.Status(err) != http.StatusNotFound {
		t.Errorf("err = %v, want a 404", err)
	}
}

// An update names the blob it replaces and is answered with 200, not 201.
func TestEditFileReplacesAFile(t *testing.T) {
	s, c := newStub(t, routes(map[string]http.HandlerFunc{
		"GET /repos/P/r/contents/d/f.md": reply(200, `{"sha":"blob1","content":"b2xk"}`),
		"PUT /repos/P/r/contents/d/f.md": reply(200, `{"commit":{"sha":"c1"}}`),
	}))
	commit, err := c.EditFile(t.Context(), "P", "r", "b", "d/f.md", "src", "m", []byte("new\xff"))
	if err != nil || commit != "c1" {
		t.Fatalf("commit = %q, %v", commit, err)
	}
	seen := s.requests()
	if seen[0].Query.Get("ref") != "b" {
		t.Errorf("read of ref %q, want b", seen[0].Query.Get("ref"))
	}
	body := seen[1].Body
	if body["sha"] != "blob1" || body["branch"] != "b" || body["message"] != "m" ||
		body["content"] != base64.StdEncoding.EncodeToString([]byte("new\xff")) {
		t.Errorf("body = %v", body)
	}
}

func TestEditFileFailures(t *testing.T) {
	const path = "/repos/P/r/contents/f"
	for name, tc := range map[string]struct {
		answers map[string]http.HandlerFunc
		status  int
		calls   int
	}{
		"unreadable": {map[string]http.HandlerFunc{"GET " + path: reply(403, `{}`)}, 403, 1},
		"moved":      {map[string]http.HandlerFunc{"PUT " + path: reply(409, `{}`)}, 409, 2},
		"no commit":  {map[string]http.HandlerFunc{"PUT " + path: reply(201, `{}`)}, 0, 2},
	} {
		s, c := newStub(t, routes(tc.answers))
		_, err := c.EditFile(t.Context(), "P", "r", "b", "f", "", "m", nil)
		if err == nil || forge.Status(err) != tc.status || len(s.requests()) != tc.calls {
			t.Errorf("%s: %v in %d calls", name, err, len(s.requests()))
		}
	}
}

func TestPullRequests(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	const branch = "maloney/security-scan-1"
	if _, _, found, err := e.bot.PRByBranch(ctx, owner, repo, branch); err != nil || found {
		t.Errorf("PR of no branch = %v, %v", found, err)
	}
	id := e.openPR(t, branch)
	pr := e.f.PRs(owner, repo)[0]
	if pr.ID != id || pr.Title != "t" || pr.From != branch || pr.To != "main" {
		t.Errorf("PR = %+v", pr)
	}
	want := func(id int, state string) {
		t.Helper()
		if got, err := e.bot.PRState(ctx, owner, repo, id); err != nil || got != state {
			t.Errorf("state = %q, %v; want %s", got, err, state)
		}
		got, gotState, found, err := e.bot.PRByBranch(ctx, owner, repo, branch)
		if err != nil || !found || got != id || gotState != state {
			t.Errorf("by branch = %d %q %v, %v; want %d %s", got, gotState, found, err, id, state)
		}
	}
	want(id, forge.PROpen)
	pull := pullPath(owner, repo, id)
	if err := e.bot.do(ctx, http.MethodPatch, pull, nil, map[string]any{"state": "closed"}, nil); err != nil {
		t.Fatal(err)
	}
	want(id, forge.PRDeclined)

	// A second PR of the same branch is the newest.
	next, err := e.bot.CreatePR(ctx, owner, repo, forge.NewPR{Title: "again", FromBranch: branch, ToBranch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	want(next, forge.PROpen)
	if err := e.bot.do(ctx, http.MethodPut, pullPath(owner, repo, next)+"/merge", nil, map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}
	want(next, forge.PRMerged)
	if _, err := e.bot.PRState(ctx, owner, repo, 99); forge.Status(err) != http.StatusNotFound {
		t.Errorf("err = %v, want a 404", err)
	}
}

// The list on GitHub carries no merged field.
func TestPRByBranchAsksThePRForItsState(t *testing.T) {
	s, c := newStub(t, routes(map[string]http.HandlerFunc{
		"GET /repos/P/r/pulls":   reply(200, `[{"number":7,"state":"closed","merged_at":"2026-01-01T00:00:00Z"}]`),
		"GET /repos/P/r/pulls/7": reply(200, `{"number":7,"state":"closed","merged":true}`),
	}))
	id, state, found, err := c.PRByBranch(t.Context(), "P", "r", "a/b")
	if err != nil || !found || id != 7 || state != forge.PRMerged {
		t.Errorf("PR = %d %q %v, %v", id, state, found, err)
	}
	q := s.requests()[0].Query
	if q.Get("head") != "P:a/b" || q.Get("state") != "all" || q.Get("direction") != "desc" {
		t.Errorf("query = %v", q)
	}
}

func TestOddPullAnswers(t *testing.T) {
	_, c := newStub(t, reply(200, `{}`))
	if _, err := c.PRState(t.Context(), "P", "r", 1); err == nil {
		t.Error("a PR without a state must fail")
	}
	if _, err := c.CreatePR(t.Context(), "P", "r", forge.NewPR{}); err == nil {
		t.Error("a created PR without a number must fail")
	}
	if _, err := c.ReplyToComment(t.Context(), "P", "r", 1, 2, "x"); err == nil {
		t.Error("a comment without an id must fail")
	}
}

func TestCommentsAndReplies(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	pr := e.openPR(t, "maloney/security-scan-1")
	first, version, err := e.bot.PostPRComment(ctx, owner, repo, pr, "one")
	if err != nil || version != 0 {
		t.Fatalf("comment = %d, %d, %v", first, version, err)
	}
	// A later scan comments on the same PR: main and the branch moved on.
	if _, err := e.f.Commit(owner, repo, "later.txt", []byte("x\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.bot.EditFile(ctx, owner, repo, "maloney/security-scan-1", "other.txt", "", "m", []byte("y\n")); err != nil {
		t.Fatal(err)
	}
	second, _, err := e.bot.PostPRComment(ctx, owner, repo, pr, "two")
	if err != nil {
		t.Fatal(err)
	}
	reply1, err := e.client(t, fakes.AliceToken).ReplyToComment(ctx, owner, repo, pr, first, "a reply")
	if err != nil {
		t.Fatal(err)
	}
	reply2, err := e.bot.ReplyToComment(ctx, owner, repo, pr, reply1, "answer")
	if err != nil {
		t.Fatal(err)
	}
	want := []fakes.Comment{
		{ID: first, Author: fakes.BotUser, Text: "one"},
		{ID: second, Author: fakes.BotUser, Text: "two"},
		{ID: reply1, Parent: first, Author: fakes.AliceUser, Text: "a reply"},
		{ID: reply2, Parent: first, Author: fakes.BotUser, Text: "answer"}, // threads are flat
	}
	if got := e.f.PRs(owner, repo)[0].Comments; !slices.Equal(got, want) {
		t.Errorf("comments = %+v, want %+v", got, want)
	}
	if _, err := e.bot.ReplyToComment(ctx, owner, repo, pr, 999, "x"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("reply to nothing = %v, want a 404", err)
	}
	var placed []struct {
		Path string
		Line int
	}
	if err := e.bot.do(ctx, http.MethodGet, pullPath(owner, repo, pr)+"/comments", nil, nil, &placed); err != nil {
		t.Fatal(err)
	}
	for _, p := range placed {
		if p.Path != marker || p.Line != 1 {
			t.Errorf("comment at %+v, want %s:1", p, marker)
		}
	}
}

// push commits files to branch through a clone.
func (e *env) push(t *testing.T, branch string, files []string) {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work")
	gittest.Git(t, e.dir, "clone", "-q", "-b", branch, e.bare(), work)
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(work, f), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gittest.Git(t, work, "add", "-A")
	gittest.Git(t, work, "commit", "-q", "-m", "many")
	gittest.Git(t, work, "push", "-q", "origin", branch)
}

func TestMarkerOnALaterPage(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	pr := e.openPR(t, "many")
	files := make([]string, 120)
	for i := range files {
		files[i] = fmt.Sprintf("+%03d.txt", i) // sorts before .maloney/
	}
	e.push(t, "many", files)
	var first []struct{ Filename string }
	if _, err := e.bot.call(ctx, http.MethodGet, pullPath(owner, repo, pr)+"/files",
		map[string][]string{"per_page": {pageSize}}, nil, &first); err != nil {
		t.Fatal(err)
	}
	if len(first) != 100 || slices.ContainsFunc(first, func(f struct{ Filename string }) bool { return f.Filename == marker }) {
		t.Fatalf("the marker must not be among the first page's %d files", len(first))
	}
	if _, _, err := e.bot.PostPRComment(ctx, owner, repo, pr, "x"); err != nil {
		t.Fatal(err)
	}
	if n := len(e.f.PRs(owner, repo)[0].Comments); n != 1 {
		t.Errorf("%d comments, want 1", n)
	}
}

func TestNoMarkerNoComment(t *testing.T) {
	s, c := newStub(t, routes(map[string]http.HandlerFunc{
		"GET /repos/P/r/pulls/7": reply(200, `{"state":"open","head":{"sha":"h"}}`),
		"GET /repos/P/r/pulls/7/files": reply(200,
			`[{"filename":"a.go","status":"added"},{"filename":".maloney/old.md","status":"removed"}]`),
	}))
	if _, _, err := c.PostPRComment(t.Context(), "P", "r", 7, "x"); err == nil || !strings.Contains(err.Error(), forge.MarkerDir) {
		t.Errorf("err = %v, want one naming %s", err, forge.MarkerDir)
	}
	for _, r := range s.requests() {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s went out", r.Method, r.Raw)
		}
	}
}

func TestCommentPlacement(t *testing.T) {
	s, c := newStub(t, routes(map[string]http.HandlerFunc{
		"GET /repos/P/r/pulls/7":           reply(200, `{"state":"open","head":{"sha":"h"}}`),
		"GET /repos/P/r/pulls/7/files":     reply(200, `[{"filename":"`+marker+`","status":"added"}]`),
		"POST /repos/P/r/pulls/7/comments": reply(201, `{"id":3000000000}`),
	}))
	id, _, err := c.PostPRComment(t.Context(), "P", "r", 7, "text")
	if err != nil || id != 3000000000 {
		t.Fatalf("comment = %d, %v", id, err)
	}
	body := s.requests()[2].Body
	for k, want := range map[string]any{"body": "text", "commit_id": "h", "path": marker, "line": 1.0, "side": "RIGHT"} {
		if body[k] != want {
			t.Errorf("%s = %v, want %v", k, body[k], want)
		}
	}
}
