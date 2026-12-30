package fakes

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

const ghRepoPath = "/repos/" + SeedProject + "/" + SeedVulnerable

type obj = map[string]any

// gh calls the GitHub API with token, wants status and decodes the answer
// into out (nil: dropped). It returns the response's headers.
func (e *env) gh(t *testing.T, token, method, path string, body any, status int, out any) http.Header {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	if !strings.HasPrefix(path, "http") {
		path = e.srv.URL + "/api/v3" + path
	}
	req, err := http.NewRequestWithContext(t.Context(), method, path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != status {
		t.Fatalf("%s %s = %d %s, want %d", method, path, resp.StatusCode, b, status)
	}
	if status >= 400 {
		var e struct{ Message string }
		if json.Unmarshal(b, &e) != nil || e.Message == "" {
			t.Errorf("%s %s: error body %s, want a message", method, path, b)
		}
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s %s: %v in %s", method, path, err, b)
		}
	}
	return resp.Header
}

type ghPull struct {
	Number int
	State  string
	Merged bool
	Head   struct{ Ref, SHA string }
	Base   struct{ Ref string }
}

type ghComment struct {
	ID        int
	Body      string
	Path      string
	Line      int
	CommitID  string `json:"commit_id"`
	InReplyTo int    `json:"in_reply_to_id"`
	User      struct{ Login string }
	ReviewID  int `json:"pull_request_review_id"`
}

type ghRef struct {
	Ref    string
	Object struct{ SHA string }
}

// ghBranch makes branch off main with files committed, and returns its head.
func (e *env) ghBranch(t *testing.T, branch string, files map[string][]byte) string {
	t.Helper()
	var ref ghRef
	e.gh(t, BotToken, "GET", ghRepoPath+"/git/ref/heads/main", nil, 200, &ref)
	e.gh(t, BotToken, "POST", ghRepoPath+"/git/refs", obj{"ref": "refs/heads/" + branch, "sha": ref.Object.SHA}, 201, nil)
	head, err := e.f.commitFiles(e.bare(), branch, ref.Object.SHA, files, "change", false)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

func (e *env) bare() string { return filepath.Join(e.f.opt.Dir, "shop", SeedVulnerable+".git") }

func (e *env) ghOpen(t *testing.T, branch string) ghPull {
	t.Helper()
	var pr ghPull
	e.gh(t, BotToken, "POST", ghRepoPath+"/pulls", obj{"title": "t", "body": "b", "head": branch, "base": "main"}, 201, &pr)
	return pr
}

func TestGitHubAuth(t *testing.T) {
	e := newEnv(t)
	var msg struct{ Message string }
	e.gh(t, "wrong", "GET", ghRepoPath, nil, 401, &msg)
	if msg.Message != "Bad credentials" {
		t.Errorf("message = %q", msg.Message)
	}
	req, _ := http.NewRequestWithContext(t.Context(), "GET", e.srv.URL+"/api/v3/users/"+SeedProject, nil)
	req.Header.Set("Authorization", "token "+BotToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("token scheme = %d", resp.StatusCode)
	}
	e.gh(t, BotToken, "GET", "/nope", nil, 404, nil)
}

func TestGitHubReposRefsContents(t *testing.T) {
	e := newEnv(t)
	var user struct{ Login string }
	e.gh(t, BotToken, "GET", "/users/"+SeedProject, nil, 200, &user)
	if user.Login != SeedProject {
		t.Errorf("user = %+v", user)
	}
	e.gh(t, BotToken, "GET", "/users/NOPE", nil, 404, nil)

	var rp struct {
		ID            int
		Name          string
		FullName      string `json:"full_name"`
		Owner         struct{ Login string }
		Archived      bool
		DefaultBranch string `json:"default_branch"`
		CloneURL      string `json:"clone_url"`
	}
	e.gh(t, BotToken, "GET", ghRepoPath, nil, 200, &rp)
	if rp.ID == 0 || rp.Name != SeedVulnerable || rp.FullName != SeedProject+"/"+SeedVulnerable ||
		rp.Owner.Login != SeedProject || rp.Archived || rp.DefaultBranch != "main" ||
		rp.CloneURL != e.srv.URL+"/scm/shop/"+SeedVulnerable+".git" {
		t.Errorf("repo = %+v", rp)
	}
	e.gh(t, BotToken, "GET", "/repos/"+SeedProject+"/nope", nil, 404, nil)

	var main, ref ghRef
	e.gh(t, BotToken, "GET", ghRepoPath+"/git/ref/heads/main", nil, 200, &main)
	create := obj{"ref": "refs/heads/maloney/scan", "sha": main.Object.SHA}
	e.gh(t, BotToken, "POST", ghRepoPath+"/git/refs", create, 201, &ref)
	if ref != (ghRef{Ref: "refs/heads/maloney/scan", Object: main.Object}) {
		t.Errorf("created ref = %+v", ref)
	}
	var msg struct{ Message string }
	e.gh(t, BotToken, "POST", ghRepoPath+"/git/refs", create, 422, &msg)
	if msg.Message != "Reference already exists" {
		t.Errorf("second create = %q", msg.Message)
	}
	e.gh(t, BotToken, "POST", ghRepoPath+"/git/refs", obj{"ref": "refs/heads/x", "sha": strings.Repeat("1", 40)}, 422, nil)
	// A branch's folder is not a branch.
	e.gh(t, BotToken, "GET", ghRepoPath+"/git/ref/heads/maloney", nil, 404, nil)
	e.gh(t, BotToken, "DELETE", ghRepoPath+"/git/refs/heads/maloney", nil, 422, nil)

	put := func(content, sha string, status int, out any) {
		t.Helper()
		body := obj{"message": "m", "branch": "maloney/scan", "content": base64.StdEncoding.EncodeToString([]byte(content))}
		if sha != "" {
			body["sha"] = sha
		}
		e.gh(t, BotToken, "PUT", ghRepoPath+"/contents/.maloney/scan", body, status, out)
	}
	var made struct {
		Content struct{ Path string }
		Commit  struct{ SHA string }
	}
	put("one\n", "", 201, &made)
	e.gh(t, BotToken, "GET", ghRepoPath+"/git/ref/heads/maloney/scan", nil, 200, &ref)
	if made.Content.Path != ".maloney/scan" || made.Commit.SHA != ref.Object.SHA {
		t.Errorf("contents = %+v, head %s", made, ref.Object.SHA)
	}
	put("two\n", "", 422, nil)
	put("two\n", strings.Repeat("1", 40), 409, nil)
	put("two\n", gittest.Git(t, e.bare(), "rev-parse", "maloney/scan:.maloney/scan"), 201, nil)
	if got := gittest.Git(t, e.bare(), "show", "maloney/scan:.maloney/scan"); got != "two" {
		t.Errorf("content = %q", got)
	}
	e.gh(t, BotToken, "PUT", ghRepoPath+"/contents/f", obj{"message": "m", "branch": "gone", "content": ""}, 404, nil)

	for _, head := range []string{ref.Object.SHA, "maloney/scan"} {
		var cmp struct{ Files []struct{ Filename string } }
		e.gh(t, BotToken, "GET", ghRepoPath+"/compare/"+main.Object.SHA+"..."+head, nil, 200, &cmp)
		if len(cmp.Files) != 1 || cmp.Files[0].Filename != ".maloney/scan" {
			t.Errorf("compare with %s = %+v", head, cmp)
		}
	}
	e.gh(t, BotToken, "GET", ghRepoPath+"/compare/main...0000000", nil, 404, nil)

	e.gh(t, BotToken, "DELETE", ghRepoPath+"/git/refs/heads/maloney/scan", nil, 204, nil)
	e.gh(t, BotToken, "DELETE", ghRepoPath+"/git/refs/heads/maloney/scan", nil, 422, nil)
	e.gh(t, BotToken, "GET", ghRepoPath+"/git/ref/heads/maloney/scan", nil, 404, nil)
}

func TestGitHubPulls(t *testing.T) {
	e := newEnv(t)
	head := e.ghBranch(t, "maloney/a", map[string][]byte{"a.txt": []byte("a\n")})
	pr := e.ghOpen(t, "maloney/a")
	want := ghPull{Number: 1, State: "open"}
	want.Head.Ref, want.Head.SHA, want.Base.Ref = "maloney/a", head, "main"
	if pr != want {
		t.Fatalf("created = %+v, want %+v", pr, want)
	}
	e.gh(t, BotToken, "POST", ghRepoPath+"/pulls", obj{"title": "t", "head": "maloney/a", "base": "main"}, 422, nil)
	e.gh(t, BotToken, "POST", ghRepoPath+"/pulls", obj{"title": "t", "head": "gone", "base": "main"}, 422, nil)
	e.gh(t, BotToken, "GET", ghRepoPath+"/pulls/99", nil, 404, nil)

	// The head follows the branch while the PR is open, and stays once it
	// is closed.
	moved, err := e.f.commitFiles(e.bare(), "maloney/a", "", map[string][]byte{"b.txt": nil}, "more", false)
	if err != nil {
		t.Fatal(err)
	}
	e.gh(t, BotToken, "PATCH", ghRepoPath+"/pulls/1", obj{"state": "closed"}, 200, &pr)
	if pr.State != "closed" || pr.Merged || pr.Head.SHA != moved {
		t.Errorf("closed = %+v, want head %s", pr, moved)
	}
	if prs := e.f.PRs(SeedProject, SeedVulnerable); prs[0].State != "DECLINED" {
		t.Errorf("Bitbucket state = %s", prs[0].State)
	}
	if _, err := e.f.commitFiles(e.bare(), "maloney/a", "", map[string][]byte{"c.txt": nil}, "late", false); err != nil {
		t.Fatal(err)
	}
	e.gh(t, BotToken, "GET", ghRepoPath+"/pulls/1", nil, 200, &pr)
	if pr.Head.SHA != moved {
		t.Errorf("head after close = %s, want %s", pr.Head.SHA, moved)
	}
	e.gh(t, BotToken, "PUT", ghRepoPath+"/pulls/1/merge", obj{}, 405, nil)

	second := e.ghOpen(t, "maloney/a")
	e.gh(t, BotToken, "PATCH", ghRepoPath+"/pulls/1", obj{"state": "open"}, 422, nil)
	list := func(query string, want ...int) {
		t.Helper()
		var prs []ghPull
		e.gh(t, BotToken, "GET", ghRepoPath+"/pulls?"+query, nil, 200, &prs)
		var got []int
		for _, p := range prs {
			got = append(got, p.Number)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("pulls?%s = %v, want %v", query, got, want)
		}
	}
	list("head="+SeedProject+":maloney/a&state=all", second.Number, 1)
	list("head="+SeedProject+":maloney/a&state=closed", 1)
	list("head="+SeedProject+":maloney/a", second.Number)
	list("head=" + SeedProject + ":other&state=all")
	list("state=all&per_page=1&page=2", 1)

	e.gh(t, BotToken, "PATCH", ghRepoPath+"/pulls/2", obj{"state": "closed"}, 200, nil)
	e.gh(t, BotToken, "PATCH", ghRepoPath+"/pulls/1", obj{"state": "open"}, 200, &pr)
	if pr.State != "open" {
		t.Errorf("reopened = %+v", pr)
	}
}

func TestGitHubMerge(t *testing.T) {
	e := newEnv(t)
	head := e.ghBranch(t, "ff", map[string][]byte{"ff.txt": []byte("x\n")})
	e.ghBranch(t, "behind", map[string][]byte{"behind.txt": []byte("x\n")})
	e.ghBranch(t, "clash", map[string][]byte{"ff.txt": []byte("other\n")})
	for i, branch := range []string{"ff", "behind", "clash"} {
		if pr := e.ghOpen(t, branch); pr.Number != i+1 {
			t.Fatalf("PR %+v", pr)
		}
	}
	var res struct{ Merged bool }
	e.gh(t, BotToken, "PUT", ghRepoPath+"/pulls/1/merge", nil, 200, &res)
	var main ghRef
	e.gh(t, BotToken, "GET", ghRepoPath+"/git/ref/heads/main", nil, 200, &main)
	if !res.Merged || main.Object.SHA != head {
		t.Errorf("merged = %v, main = %s, want %s", res.Merged, main.Object.SHA, head)
	}
	var pr ghPull
	e.gh(t, BotToken, "GET", ghRepoPath+"/pulls/1", nil, 200, &pr)
	if pr.State != "closed" || !pr.Merged {
		t.Errorf("PR = %+v", pr)
	}
	// The files stay those the PR brought.
	var files []struct{ Filename, Status string }
	e.gh(t, BotToken, "GET", ghRepoPath+"/pulls/1/files", nil, 200, &files)
	if len(files) != 1 || files[0].Filename != "ff.txt" || files[0].Status != "added" {
		t.Errorf("files after the merge = %+v", files)
	}
	e.gh(t, BotToken, "PATCH", ghRepoPath+"/pulls/1", obj{"state": "open"}, 422, nil)

	// main moved: a merge commit keeps both sides, a conflict is refused.
	e.gh(t, BotToken, "PUT", ghRepoPath+"/pulls/2/merge", nil, 200, nil)
	if got := gittest.Git(t, e.bare(), "ls-tree", "--name-only", "main", "ff.txt", "behind.txt"); got != "behind.txt\nff.txt" {
		t.Errorf("main holds %q", got)
	}
	e.gh(t, BotToken, "PUT", ghRepoPath+"/pulls/3/merge", nil, 405, nil)
}

func TestGitHubPullFilesPages(t *testing.T) {
	e := newEnv(t)
	changed := map[string][]byte{"README.md": []byte("new\n")}
	for i := range 34 {
		changed[fmt.Sprintf("many/%02d.txt", i)] = []byte("x\n")
	}
	e.ghBranch(t, "many", changed)
	e.ghOpen(t, "many")
	type file struct{ Filename, Status string }

	got := map[string]string{}
	next, pages := ghRepoPath+"/pulls/1/files", 0
	for next != "" {
		var fs []file
		link := e.gh(t, BotToken, "GET", next, nil, 200, &fs).Get("Link")
		if pages++; pages == 1 && len(fs) != 30 {
			t.Errorf("first page = %d files, want 30", len(fs))
		}
		for _, f := range fs {
			got[f.Filename] = f.Status
		}
		url, rel, _ := strings.Cut(link, ">; ")
		if link != "" && rel != `rel="next"` {
			t.Fatalf("Link = %q", link)
		}
		next = strings.TrimPrefix(url, "<")
	}
	if pages != 2 || len(got) != 35 || got["README.md"] != "modified" || got["many/33.txt"] != "added" {
		t.Errorf("%d pages, %d files: %v", pages, len(got), got)
	}
	var fs []file
	if link := e.gh(t, BotToken, "GET", ghRepoPath+"/pulls/1/files?per_page=500", nil, 200, &fs).Get("Link"); link != "" || len(fs) != 35 {
		t.Errorf("one page: %d files, Link %q", len(fs), link)
	}
	if e.gh(t, BotToken, "GET", ghRepoPath+"/pulls/1/files?page=9", nil, 200, &fs); len(fs) != 0 {
		t.Errorf("past the end = %v", fs)
	}
}

// ghDelivery is one delivery a ghReceiver got, its signature checked.
type ghDelivery struct {
	event, id string
	body      obj
}

func newGHReceiver(t *testing.T, secret string) (string, <-chan ghDelivery) {
	ch := make(chan ghDelivery, 32)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		if sig := r.Header.Get("X-Hub-Signature-256"); sig != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Errorf("signature = %q", sig)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" || r.Header.Get("X-Event-Key") != "" {
			t.Errorf("headers = %v", r.Header)
		}
		d := ghDelivery{event: r.Header.Get("X-GitHub-Event"), id: r.Header.Get("X-GitHub-Delivery")}
		if err := json.Unmarshal(body, &d.body); err != nil {
			t.Errorf("body: %v", err)
		}
		ch <- d
	}))
	t.Cleanup(srv.Close)
	return srv.URL, ch
}

func TestGitHubReviewComments(t *testing.T) {
	e := newEnv(t)
	head := e.ghBranch(t, "c", map[string][]byte{"a.txt": []byte("a\n")})
	e.ghOpen(t, "c")
	path := ghRepoPath + "/pulls/1/comments"
	thread := func(commit, file string) obj {
		return obj{"body": "finding", "commit_id": commit, "path": file, "line": 1, "side": "RIGHT"}
	}
	var first, second, reply, nested ghComment
	e.gh(t, BotToken, "POST", path, thread(head, "a.txt"), 201, &first)
	e.gh(t, BotToken, "POST", path, thread(head, "a.txt"), 201, &second)
	if first.ID == second.ID || first.Path != "a.txt" || first.Line != 1 || first.CommitID != head ||
		first.Body != "finding" || first.User.Login != BotUser || first.InReplyTo != 0 || first.ReviewID == 0 {
		t.Errorf("threads = %+v, %+v", first, second)
	}
	e.gh(t, BotToken, "POST", path, thread(head, "main.go"), 422, nil)
	e.gh(t, BotToken, "POST", path, thread(strings.Repeat("1", 40), "a.txt"), 422, nil)

	e.gh(t, AliceToken, "POST", path, obj{"body": "why", "in_reply_to": first.ID}, 201, &reply)
	e.gh(t, BotToken, "POST", path, obj{"body": "because", "in_reply_to": reply.ID}, 201, &nested)
	if reply.InReplyTo != first.ID || nested.InReplyTo != first.ID || nested.Path != "a.txt" || reply.User.Login != AliceUser {
		t.Errorf("replies = %+v, %+v; want both under %d", reply, nested, first.ID)
	}
	e.gh(t, BotToken, "POST", path, obj{"body": "x", "in_reply_to": 999}, 404, nil)

	// A Bitbucket comment is on the same PR but no review comment.
	cid, _, err := e.client(t, BotToken).PostPRComment(t.Context(), SeedProject, SeedVulnerable, 1, "plain")
	if err != nil {
		t.Fatal(err)
	}
	e.gh(t, BotToken, "POST", path, obj{"body": "x", "in_reply_to": cid}, 404, nil)
	var all []ghComment
	e.gh(t, BotToken, "GET", path, nil, 200, &all)
	if len(all) != 4 || all[3] != nested {
		t.Errorf("comments = %+v", all)
	}
	if prs := e.f.PRs(SeedProject, SeedVulnerable); len(prs[0].Comments) != 5 {
		t.Errorf("the PR holds %d comments, want 5", len(prs[0].Comments))
	}
}

func TestGitHubHooks(t *testing.T) {
	e := newEnv(t)
	url, got := newGHReceiver(t, "s3")
	hooks := ghRepoPath + "/hooks"
	conf := obj{"url": url, "content_type": "json", "secret": "s3", "insecure_ssl": "0"}
	body := obj{"name": "web", "active": true, "events": []string{"pull_request", "pull_request_review_comment"}, "config": conf}
	e.gh(t, BotToken, "GET", hooks, nil, 404, nil)
	e.gh(t, BotToken, "POST", hooks, body, 404, nil)
	e.gh(t, AdminToken, "POST", hooks, obj{"name": "web"}, 422, nil)

	type hookJSON struct {
		ID     int
		Name   string
		Active bool
		Events []string
		Config map[string]string
	}
	var made hookJSON
	e.gh(t, AdminToken, "POST", hooks, body, 201, &made)
	if made.Name != "web" || !made.Active || len(made.Events) != 2 || made.Config["url"] != url ||
		made.Config["content_type"] != "json" || made.Config["insecure_ssl"] != "0" || made.Config["secret"] != "********" {
		t.Errorf("created = %+v", made)
	}
	seen := map[string]bool{}
	recv := func(event string) obj {
		t.Helper()
		d := waittest.Recv(t, event, got)
		if d.event != event || d.id == "" || seen[d.id] {
			t.Fatalf("delivery = %+v, want a new %s", d, event)
		}
		seen[d.id] = true
		return d.body
	}
	if ping := recv("ping"); ping["hook_id"] != float64(made.ID) || ping["zen"] == "" {
		t.Errorf("ping = %v", ping)
	}

	head := e.ghBranch(t, "h", map[string][]byte{"a.txt": []byte("a\n")})
	e.ghOpen(t, "h")
	comments := ghRepoPath + "/pulls/1/comments"
	var first ghComment
	e.gh(t, BotToken, "POST", comments, obj{"body": "finding", "commit_id": head, "path": "a.txt", "line": 1}, 201, &first)
	c := recv("pull_request_review_comment")
	if _, reply := c["comment"].(obj)["in_reply_to_id"]; reply || c["action"] != "created" {
		t.Errorf("thread event = %v", c)
	}
	// A Bitbucket comment does not reach GitHub hooks: the next delivery is
	// the reply.
	if _, _, err := e.client(t, BotToken).PostPRComment(t.Context(), SeedProject, SeedVulnerable, 1, "plain"); err != nil {
		t.Fatal(err)
	}
	e.gh(t, AliceToken, "POST", comments, obj{"body": "why", "in_reply_to": first.ID}, 201, nil)
	c = recv("pull_request_review_comment")
	cm := c["comment"].(obj)
	if cm["body"] != "why" || cm["in_reply_to_id"] != float64(first.ID) || cm["user"].(obj)["login"] != AliceUser ||
		cm["author_association"] != "COLLABORATOR" || cm["path"] != "a.txt" || cm["line"] != 1.0 || c["pull_request"].(obj)["number"] != 1.0 ||
		c["repository"].(obj)["full_name"] != SeedProject+"/"+SeedVulnerable ||
		c["repository"].(obj)["owner"].(obj)["login"] != SeedProject || c["sender"].(obj)["login"] != AliceUser {
		t.Errorf("reply event = %v", c)
	}

	pull := func(action, state string, merged bool) {
		t.Helper()
		p := recv("pull_request")
		pr := p["pull_request"].(obj)
		if p["action"] != action || p["number"] != 1.0 || pr["state"] != state || pr["merged"] != merged {
			t.Errorf("event = %v, want %s %s merged=%v", p, action, state, merged)
		}
	}
	decline(t, e, AliceToken, 1, http.StatusOK) // through Bitbucket
	pull("closed", "closed", false)
	e.gh(t, BotToken, "PATCH", ghRepoPath+"/pulls/1", obj{"state": "open"}, 200, nil)
	pull("reopened", "open", false)

	// Inactive: the close is not delivered, the merge after it is the next.
	hook := hooks + "/" + itoa(made.ID)
	e.gh(t, AdminToken, "PATCH", hook, obj{"active": false}, 200, &made)
	if made.Active || len(made.Events) != 2 || made.Config["url"] != url {
		t.Errorf("patched = %+v", made)
	}
	e.gh(t, BotToken, "PATCH", ghRepoPath+"/pulls/1", obj{"state": "closed"}, 200, nil)
	e.gh(t, BotToken, "PATCH", ghRepoPath+"/pulls/1", obj{"state": "open"}, 200, nil)
	e.gh(t, AdminToken, "PATCH", hook, obj{"active": true}, 200, nil)
	e.gh(t, BotToken, "PUT", ghRepoPath+"/pulls/1/merge", nil, 200, nil)
	pull("closed", "closed", true)

	e.gh(t, BotToken, "DELETE", hook, nil, 404, nil)
	e.gh(t, AdminToken, "DELETE", hook, nil, 204, nil)
	e.gh(t, AdminToken, "DELETE", hook, nil, 404, nil)
	var left []hookJSON
	if e.gh(t, AdminToken, "GET", hooks, nil, 200, &left); len(left) != 0 {
		t.Errorf("hooks left = %+v", left)
	}
}

func TestGitHubInvitations(t *testing.T) {
	e := newEnv(t)
	member := ghRepoPath + "/collaborators/" + BotUser
	permission := func(user, want string) {
		t.Helper()
		var p struct {
			Permission string
			User       struct{ Login string }
		}
		e.gh(t, AdminToken, "GET", ghRepoPath+"/collaborators/"+user+"/permission", nil, 200, &p)
		if p.Permission != want || p.User.Login != user {
			t.Errorf("permission = %+v, want %s %s", p, user, want)
		}
	}
	push := obj{"permission": "push"}
	e.gh(t, BotToken, "GET", member+"/permission", nil, 403, nil)
	e.gh(t, BotToken, "PUT", member, push, 403, nil)
	permission(AdminUser, "admin")
	permission(BotUser, "none")

	var inv, again struct{ ID int }
	e.gh(t, AdminToken, "PUT", member, push, 201, &inv)
	e.gh(t, AdminToken, "PUT", member, push, 201, &again)
	if inv.ID == 0 || again != inv {
		t.Errorf("invitations = %+v, %+v", inv, again)
	}
	permission(BotUser, "none")
	var list []struct {
		ID         int
		Repository struct {
			FullName string `json:"full_name"`
		}
	}
	e.gh(t, BotToken, "GET", "/user/repository_invitations", nil, 200, &list)
	if len(list) != 1 || list[0].ID != inv.ID || list[0].Repository.FullName != SeedProject+"/"+SeedVulnerable {
		t.Fatalf("invitations = %+v", list)
	}
	accept := "/user/repository_invitations/" + itoa(inv.ID)
	e.gh(t, AliceToken, "PATCH", accept, nil, 404, nil)
	e.gh(t, BotToken, "PATCH", accept, nil, 204, nil)
	e.gh(t, BotToken, "PATCH", accept, nil, 404, nil)
	permission(BotUser, "write")
	if perm, err := e.client(t, AdminToken).UserPermissionOn(t.Context(), SeedProject, SeedVulnerable, BotUser); !perm.CanWrite() || err != nil {
		t.Errorf("Bitbucket permission = %q, %v", perm, err)
	}
	e.gh(t, AdminToken, "PUT", member, push, 204, nil)
	e.gh(t, AdminToken, "DELETE", member, nil, 204, nil)
	permission(BotUser, "none")

	// Removing drops a pending invitation too.
	e.gh(t, AdminToken, "PUT", member, push, 201, nil)
	e.gh(t, AdminToken, "DELETE", member, nil, 204, nil)
	if e.gh(t, BotToken, "GET", "/user/repository_invitations", nil, 200, &list); len(list) != 0 {
		t.Errorf("invitations after the removal = %+v", list)
	}
	e.f.Grant(SeedProject, AliceUser, "PROJECT_WRITE")
	permission(AliceUser, "write")
}

// A request is recorded, and as a write only when it is one: a clone is a POST
// as well, a refused push a write all the same.
func TestRequests(t *testing.T) {
	e := newEnv(t)
	host := strings.TrimPrefix(e.srv.URL, "http://")
	remote := "http://x-access-token:" + BotToken + "@" + host + "/scm/shop/" + SeedClean + ".git"
	dir := t.TempDir()
	git := func(args ...string) error {
		_, err := gittest.Run(gittest.Bin(t), dir, nil, []string{"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS="}, args...)
		return err
	}
	writes := func() (out []string) {
		for _, r := range e.f.Requests() {
			if r.Writes() {
				out = append(out, r.String())
			}
		}
		return out
	}
	if err := git("clone", "-q", remote, "."); err != nil {
		t.Fatal(err)
	}
	e.gh(t, BotToken, "GET", ghRepoPath, nil, 200, nil)
	if got := writes(); len(got) != 0 || len(e.f.Requests()) < 3 {
		t.Fatalf("writes after a clone and a GET = %q of %v", got, e.f.Requests())
	}
	if err := git("push", "-q", "origin", "HEAD:refs/heads/pushed"); err == nil {
		t.Error("the fake took a push")
	}
	if got := writes(); len(got) == 0 || !strings.Contains(got[len(got)-1], "git-receive-pack") {
		t.Errorf("writes after a push = %q", got)
	}
	n := len(writes())
	e.gh(t, "wrong", "DELETE", ghRepoPath+"/hooks/1", nil, 401, nil)
	if got := writes(); len(got) != n+1 {
		t.Errorf("writes after a refused DELETE = %q", got)
	}
}

func TestGitBasicAuth(t *testing.T) {
	e := newEnv(t)
	host := strings.TrimPrefix(e.srv.URL, "http://")
	clone := func(token string) error {
		_, err := gittest.Run(gittest.Bin(t), t.TempDir(), nil, []string{"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS="},
			"clone", "-q", "http://x-access-token:"+token+"@"+host+"/scm/shop/"+SeedClean+".git", "out")
		return err
	}
	if err := clone(BotToken); err != nil {
		t.Errorf("clone = %v", err)
	}
	if err := clone("wrong"); err == nil {
		t.Error("clone with an unknown token went through")
	}
}
