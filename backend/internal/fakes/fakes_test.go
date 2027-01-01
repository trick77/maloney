package fakes

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

type env struct {
	f   *Server
	srv *httptest.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	f, err := New(Options{Dir: t.TempDir(), GitBin: gittest.Bin(t), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f.Handler())
	t.Cleanup(srv.Close)
	return &env{f: f, srv: srv}
}

func (e *env) client(t *testing.T, token string) *bitbucket.Client {
	t.Helper()
	c, err := bitbucket.New("t", config.Forge{BaseURL: e.srv.URL, Token: token, Username: BotUser},
		slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReposAndGit(t *testing.T) {
	e := newEnv(t)
	bot := e.client(t, BotToken)
	ctx := t.Context()

	repos, err := bot.ListProjectRepos(ctx, SeedProject)
	if err != nil {
		t.Fatal(err)
	}
	var slugs []string
	for _, r := range repos {
		slugs = append(slugs, r.Slug)
	}
	if want := []string{SeedVulnerable, SeedClean, SeedInfra, SeedLarge}; !slices.Equal(slugs, want) {
		t.Fatalf("repos = %v, want %v", slugs, want)
	}
	team := &config.Team{ExcludeRepos: config.DefaultExcludeRepos()}
	if !team.Excluded(SeedInfra) || team.Excluded(SeedVulnerable) {
		t.Error("the infra seed must match the default exclusions, the others not")
	}
	if err := bot.GetProject(ctx, "NOPE"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("unknown project = %v", err)
	}
	if _, err := e.client(t, "wrong").RepoInfo(ctx, SeedProject, SeedClean); forge.Status(err) != http.StatusUnauthorized {
		t.Errorf("unknown token = %v", err)
	}

	ref, err := bot.DefaultBranch(ctx, SeedProject, SeedVulnerable)
	if err != nil || ref != "refs/heads/main" {
		t.Fatalf("default branch = %q, %v", ref, err)
	}
	head, found, err := bot.BranchHead(ctx, SeedProject, SeedVulnerable, "main")
	if err != nil || !found {
		t.Fatalf("head = %v, %v", found, err)
	}
	cloneURL, err := bot.CloneURL(ctx, SeedProject, SeedVulnerable)
	if err != nil || !strings.HasPrefix(cloneURL, e.srv.URL+"/scm/shop/") {
		t.Fatalf("clone URL = %q, %v", cloneURL, err)
	}

	// The clone's head is the REST head; the vulnerable file is one the
	// scan reads, with the flaw where the constants say.
	git := gitrepo.New(gittest.Bin(t), t.TempDir(), SmallMax)
	repo := gitrepo.Repo{Team: "t", Project: SeedProject, Slug: SeedVulnerable}
	got, _, err := git.Fetch(ctx, repo, cloneURL, "Bearer "+BotToken, "main")
	if err != nil || got != head {
		t.Fatalf("fetch = %q, %v; want %q", got, err, head)
	}
	tree, err := git.Open(ctx, repo, head)
	if err != nil {
		t.Fatal(err)
	}
	layout := files.NewLayout(tree.Entries())
	for _, ent := range tree.Entries() {
		if ent.Path == FlawFile {
			if reason := files.Classify(ent, layout); reason != "" {
				t.Errorf("%s skipped: %s", FlawFile, reason)
			}
		}
	}
	body, err := tree.Read(ctx, FlawFile, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(string(body), "\n"); lines[FlawLine-1] != Flaw {
		t.Errorf("line %d = %q, want the flaw", FlawLine, lines[FlawLine-1])
	}

	// The small seeds fit under SmallMax, the large one does not fit under
	// LargeBytes.
	for _, slug := range []string{SeedClean, SeedInfra} {
		u, _ := bot.CloneURL(ctx, SeedProject, slug)
		if _, _, err := git.Fetch(ctx, gitrepo.Repo{Team: "t", Project: SeedProject, Slug: slug}, u, "Bearer "+BotToken, "main"); err != nil {
			t.Errorf("fetch %s under %d: %v", slug, SmallMax, err)
		}
	}
	big := gitrepo.New(gittest.Bin(t), t.TempDir(), LargeBytes)
	u, _ := bot.CloneURL(ctx, SeedProject, SeedLarge)
	if _, _, err := big.Fetch(ctx, gitrepo.Repo{Team: "t", Project: SeedProject, Slug: SeedLarge}, u, "Bearer "+BotToken, "main"); !errors.Is(err, gitrepo.ErrTooLarge) {
		t.Errorf("fetch %s under %d = %v, want too large", SeedLarge, LargeBytes, err)
	}
	if _, _, err := git.Fetch(ctx, repo, cloneURL, "Bearer wrong", "main"); err == nil {
		t.Error("fetch with an unknown token went through")
	}

	// A push moves the head REST reports.
	moved, err := e.f.Commit(SeedProject, SeedVulnerable, "NOTES.md", []byte("moved\n"))
	if err != nil {
		t.Fatal(err)
	}
	if now, _, _ := bot.BranchHead(ctx, SeedProject, SeedVulnerable, "main"); now != moved || now == head {
		t.Errorf("head after a push = %q, want %q", now, moved)
	}
	// The push's change, whichever way round the commits are named.
	for _, pair := range [][2]string{{head, moved}, {moved, head}} {
		if paths, err := bot.ChangedPaths(ctx, SeedProject, SeedVulnerable, pair[0], pair[1]); err != nil ||
			!slices.Equal(paths, []string{"NOTES.md"}) {
			t.Errorf("ChangedPaths(%s, %s) = %v, %v; want NOTES.md", pair[0], pair[1], paths, err)
		}
	}
	if _, err := bot.ChangedPaths(ctx, SeedProject, SeedVulnerable, head, "0000000"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("ChangedPaths with an unknown commit = %v, want 404", err)
	}
	if _, err := e.f.Commit(SeedProject, "nope", "x", nil); err == nil {
		t.Error("commit to an unknown repo went through")
	}
}

func TestGitBasicAuth(t *testing.T) {
	e := newEnv(t)
	host := strings.TrimPrefix(e.srv.URL, "http://")
	clone := func(token string) error {
		_, err := gittest.Run(gittest.Bin(t), t.TempDir(), nil, []string{"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS="},
			"clone", "-q", "http://"+BotUser+":"+token+"@"+host+"/scm/shop/"+SeedClean+".git", "out")
		return err
	}
	if err := clone(BotToken); err != nil {
		t.Errorf("clone = %v", err)
	}
	if err := clone("wrong"); err == nil {
		t.Error("clone with an unknown token went through")
	}
}

// The report's calls: branch, marker file, PR, comments.
func TestPullRequestFlow(t *testing.T) {
	e := newEnv(t)
	bot := e.client(t, BotToken)
	ctx := t.Context()
	head, _, _ := bot.BranchHead(ctx, SeedProject, SeedVulnerable, "main")

	if err := bot.CreateBranch(ctx, SeedProject, SeedVulnerable, "maloney/scan", head); err != nil {
		t.Fatal(err)
	}
	if err := bot.CreateBranch(ctx, SeedProject, SeedVulnerable, "maloney/scan", head); forge.Status(err) != http.StatusConflict {
		t.Errorf("second create = %v, want 409", err)
	}
	commit, err := bot.EditFile(ctx, SeedProject, SeedVulnerable, "maloney/scan", ".maloney/scan", "", "marker", []byte("x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bot.EditFile(ctx, SeedProject, SeedVulnerable, "maloney/scan", ".maloney/scan", "", "again", []byte("y\n")); forge.Status(err) != http.StatusConflict {
		t.Errorf("edit of an existing file without source = %v, want 409", err)
	}
	if _, err := bot.EditFile(ctx, SeedProject, SeedVulnerable, "maloney/scan", ".maloney/scan", head, "stale", []byte("y\n")); forge.Status(err) != http.StatusConflict {
		t.Errorf("edit from a stale source = %v, want 409", err)
	}
	if _, err := bot.EditFile(ctx, SeedProject, SeedVulnerable, "maloney/scan", ".maloney/scan", commit, "ok", []byte("y\n")); err != nil {
		t.Errorf("edit from the head = %v", err)
	}
	if _, err := bot.EditFile(ctx, SeedProject, SeedVulnerable, "gone", "f", "", "m", nil); forge.Status(err) != http.StatusNotFound {
		t.Errorf("edit on a missing branch = %v, want 404", err)
	}

	info, _ := bot.RepoInfo(ctx, SeedProject, SeedVulnerable)
	reviewers, err := bot.DefaultReviewers(ctx, SeedProject, SeedVulnerable, info.ID, "maloney/scan", "main")
	if err != nil || len(reviewers) != 0 {
		t.Errorf("default reviewers = %v, %v", reviewers, err)
	}
	if _, _, found, err := bot.PRByBranch(ctx, SeedProject, SeedVulnerable, "maloney/scan"); found || err != nil {
		t.Errorf("PR before create = %v, %v", found, err)
	}
	pr := forge.NewPR{Title: "scan", FromBranch: "maloney/scan", ToBranch: "main", Reviewers: []string{AliceUser}}
	id, err := bot.CreatePR(ctx, SeedProject, SeedVulnerable, pr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bot.CreatePR(ctx, SeedProject, SeedVulnerable, pr); forge.Status(err) != http.StatusConflict {
		t.Errorf("duplicate PR = %v, want 409", err)
	}
	if got, state, found, err := bot.PRByBranch(ctx, SeedProject, SeedVulnerable, "maloney/scan"); got != id || state != "OPEN" || !found || err != nil {
		t.Errorf("PR by branch = %d %s %v %v", got, state, found, err)
	}
	if state, err := bot.PRState(ctx, SeedProject, SeedVulnerable, id); state != "OPEN" || err != nil {
		t.Errorf("PR state = %q, %v", state, err)
	}
	if _, err := bot.PRState(ctx, SeedProject, SeedVulnerable, 99); forge.Status(err) != http.StatusNotFound {
		t.Errorf("unknown PR = %v", err)
	}

	cid, _, err := bot.PostPRComment(ctx, SeedProject, SeedVulnerable, id, "finding")
	if err != nil {
		t.Fatal(err)
	}
	alice := e.client(t, AliceToken)
	rid, err := alice.ReplyToComment(ctx, SeedProject, SeedVulnerable, id, cid, "Fehlalarm")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.ReplyToComment(ctx, SeedProject, SeedVulnerable, id, 999, "x"); forge.Status(err) != http.StatusBadRequest {
		t.Errorf("reply to an unknown comment = %v", err)
	}
	c, err := bot.FetchPRComment(ctx, SeedProject, SeedVulnerable, id, rid)
	if err != nil || c.Text != "Fehlalarm" || c.Author.Name != AliceUser {
		t.Errorf("reply = %+v, %v", c, err)
	}
	if _, err := bot.FetchPRComment(ctx, SeedProject, SeedVulnerable, id, 999); forge.Status(err) != http.StatusNotFound {
		t.Errorf("unknown comment = %v", err)
	}
	prs := e.f.PRs(SeedProject, SeedVulnerable)
	if len(prs) != 1 || len(prs[0].Comments) != 2 || prs[0].Comments[1].Parent != cid {
		t.Errorf("PRs = %+v", prs)
	}
	if e.f.PRs(SeedProject, "nope") != nil {
		t.Error("PRs of an unknown repo")
	}

	decline(t, e, AliceToken, id, http.StatusOK)
	decline(t, e, AliceToken, id, http.StatusConflict)
	if state, _ := bot.PRState(ctx, SeedProject, SeedVulnerable, id); state != "DECLINED" {
		t.Errorf("state after decline = %q", state)
	}
	if err := bot.DeleteBranch(ctx, SeedProject, SeedVulnerable, "maloney/scan"); err != nil {
		t.Errorf("delete branch = %v", err)
	}
	if err := bot.DeleteBranch(ctx, SeedProject, SeedVulnerable, "maloney/scan"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("second delete = %v, want 404", err)
	}
}

// decline posts a PR decline as token's user, wanting status.
func decline(t *testing.T, e *env, token string, id, want int) {
	t.Helper()
	url := e.srv.URL + "/rest/api/1.0/projects/" + SeedProject + "/repos/" + SeedVulnerable + "/pull-requests/" +
		itoa(id) + "/decline"
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		t.Errorf("decline = %d, want %d", resp.StatusCode, want)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// receiver records signed deliveries.
type receiver struct {
	mu     sync.Mutex
	secret string
	got    []map[string]any
	srv    *httptest.Server
}

func newReceiver(t *testing.T, secret string, onEvent func(map[string]any)) *receiver {
	rc := &receiver{secret: secret}
	rc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(rc.secret))
		mac.Write(body)
		if r.Header.Get("X-Hub-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		var p map[string]any
		_ = json.Unmarshal(body, &p)
		if p["eventKey"] != r.Header.Get("X-Event-Key") {
			http.Error(w, "event key mismatch", http.StatusBadRequest)
			return
		}
		rc.mu.Lock()
		rc.got = append(rc.got, p)
		rc.mu.Unlock()
		if onEvent != nil {
			onEvent(p)
		}
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

// Onboarding's calls, then deliveries: signed with the stored secret, to
// project and repo hooks taking the event, before the call returns, and a
// receiver calling back in is served meanwhile.
func TestWebhooksAndPermissions(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.client(t, AdminToken)
	bot := e.client(t, BotToken)

	if _, err := bot.ListWebhooks(ctx, SeedProject, ""); forge.Status(err) != http.StatusForbidden {
		t.Errorf("bot lists hooks = %v, want 403", err)
	}
	if _, err := admin.ListWebhooks(ctx, "NOPE", ""); forge.Status(err) != http.StatusNotFound {
		t.Errorf("hooks of an unknown project = %v", err)
	}
	if perm, err := admin.UserPermissionOn(ctx, SeedProject, SeedVulnerable, BotUser); perm != "" || err != nil {
		t.Errorf("bot's permission before = %q, %v", perm, err)
	}
	if err := admin.GrantUserPermission(ctx, SeedProject, "", BotUser, "PROJECT_WRITE"); err != nil {
		t.Fatal(err)
	}
	if perm, err := admin.UserPermissionOn(ctx, SeedProject, SeedVulnerable, BotUser); !perm.CanWrite() || err != nil {
		t.Errorf("bot's permission after = %q, %v", perm, err)
	}
	e.f.Grant(SeedProject+"/"+SeedClean, AliceUser, "REPO_ADMIN")
	alice := e.client(t, AliceToken)
	if _, err := alice.ListWebhooks(ctx, SeedProject, SeedClean); err != nil {
		t.Errorf("repo admin lists the repo's hooks = %v", err)
	}
	if _, err := alice.ListWebhooks(ctx, SeedProject, SeedVulnerable); forge.Status(err) != http.StatusForbidden {
		t.Errorf("repo admin lists another repo's hooks = %v", err)
	}

	rc := newReceiver(t, "s3", func(p map[string]any) {
		// A reply from inside the delivery: served while the first one is
		// still being delivered, and delivered itself before it returns.
		if c, _ := p["comment"].(map[string]any); c != nil && c["text"] == "Fehlalarm" {
			if _, _, err := bot.PostPRComment(t.Context(), SeedProject, SeedVulnerable, 1, "confirmed"); err != nil {
				t.Errorf("reply from the receiver: %v", err)
			}
		}
	})
	hook := bitbucket.Webhook{Name: "maloney", URL: rc.srv.URL, Active: true,
		Events: []string{"pr:comment:added", "pr:declined"}}
	hook.Configuration.Secret = "s3"
	created, err := admin.CreateWebhook(ctx, SeedProject, "", hook)
	if err != nil {
		t.Fatal(err)
	}
	other := hook
	other.URL = rc.srv.URL + "/repo"
	other.Events = []string{"pr:merged"}
	repoHook, err := admin.CreateWebhook(ctx, SeedProject, SeedVulnerable, other)
	if err != nil {
		t.Fatal(err)
	}
	hooks, err := admin.ListWebhooks(ctx, SeedProject, "")
	if err != nil || len(hooks) != 1 || hooks[0]["url"] != rc.srv.URL {
		t.Fatalf("project hooks = %v, %v", hooks, err)
	}
	if conf, _ := hooks[0]["configuration"].(map[string]any); len(conf) == 0 || conf["secret"] != nil {
		t.Errorf("listed configuration = %v, want set but not the secret", conf)
	}
	hook.Name = "renamed"
	if _, err := admin.UpdateWebhook(ctx, SeedProject, "", created.ID, hook); err != nil {
		t.Errorf("update = %v", err)
	}
	if _, err := admin.UpdateWebhook(ctx, SeedProject, "", 999, hook); forge.Status(err) != http.StatusNotFound {
		t.Errorf("update of an unknown hook = %v", err)
	}

	head, _, _ := bot.BranchHead(ctx, SeedProject, SeedVulnerable, "main")
	_ = bot.CreateBranch(ctx, SeedProject, SeedVulnerable, "b", head)
	_, _ = bot.EditFile(ctx, SeedProject, SeedVulnerable, "b", "f.txt", "", "m", []byte("f\n"))
	id, err := bot.CreatePR(ctx, SeedProject, SeedVulnerable, forge.NewPR{Title: "t", FromBranch: "b", ToBranch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	cid, _, _ := bot.PostPRComment(ctx, SeedProject, SeedVulnerable, id, "finding")
	if _, err := alice.ReplyToComment(ctx, SeedProject, SeedVulnerable, id, cid, "Fehlalarm"); err != nil {
		t.Fatal(err)
	}
	decline(t, e, AliceToken, id, http.StatusOK)

	rc.mu.Lock()
	got := slices.Clone(rc.got)
	rc.mu.Unlock()
	var keys []string
	for _, p := range got {
		keys = append(keys, p["eventKey"].(string))
	}
	want := []string{"pr:comment:added", "pr:comment:added", "pr:comment:added", "pr:declined"}
	if !slices.Equal(keys, want) {
		t.Fatalf("delivered = %v, want %v", keys, want)
	}
	reply := got[1]
	if reply["commentParentId"] != float64(cid) {
		t.Errorf("reply's commentParentId = %v, want %d", reply["commentParentId"], cid)
	}
	pr := reply["pullRequest"].(map[string]any)
	to := pr["toRef"].(map[string]any)["repository"].(map[string]any)
	if pr["id"] != float64(id) || to["slug"] != SeedVulnerable || to["project"].(map[string]any)["key"] != SeedProject {
		t.Errorf("reply's pullRequest = %v", pr)
	}
	if author := reply["comment"].(map[string]any)["author"].(map[string]any); author["name"] != AliceUser || author["slug"] != AliceUser {
		t.Errorf("reply's author = %v", author)
	}
	if _, top := got[0]["commentParentId"]; top {
		t.Error("a top-level comment carries commentParentId")
	}
	for _, d := range e.f.Deliveries() {
		if d.Status != http.StatusOK || d.URL != rc.srv.URL {
			t.Errorf("delivery %+v", d)
		}
	}

	// A wrong secret is refused by the receiver; the request still
	// succeeds.
	rc.mu.Lock()
	rc.secret = "other"
	rc.mu.Unlock()
	if _, _, err := bot.PostPRComment(ctx, SeedProject, SeedVulnerable, id, "late"); err != nil {
		t.Errorf("comment with a failing delivery = %v", err)
	}
	if ds := e.f.Deliveries(); ds[len(ds)-1].Status != http.StatusUnauthorized {
		t.Errorf("last delivery = %+v", ds[len(ds)-1])
	}
	if err := admin.DeleteWebhook(ctx, SeedProject, SeedVulnerable, repoHook.ID); err != nil {
		t.Errorf("delete = %v", err)
	}
	if err := admin.DeleteWebhook(ctx, SeedProject, SeedVulnerable, repoHook.ID); forge.Status(err) != http.StatusNotFound {
		t.Errorf("second delete = %v", err)
	}
}

// The model gateway through maloney's own client: profile, scan finding the
// flaw line, judge rating it critical with the evidence as proof.
func TestModel(t *testing.T) {
	e := newEnv(t)
	lookup := func(name string) (string, bool) {
		v, ok := map[string]string{"LLMWIRE_LITELLM_BASE_URL": e.srv.URL + "/v1",
			"LLMWIRE_LITELLM_MODELS": "mimo-v2.6-pro"}[name]
		return v, ok
	}
	c, err := llm.New(llm.Options{Model: "mimo-v2.6-pro", APIKey: "k", Env: lookup, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	if p := scan.Profile(ctx, c, scan.ProfileRequest{Prompt: "## File: go.mod\n    1  module x\n"}); p.Err != nil {
		t.Errorf("profile: %+v", p)
	}
	prompt := "## File: " + FlawFile + "\n" + render(apiHandlers)
	res := scan.Scan(ctx, c, scan.Request{Prompt: prompt})
	if res.Err != nil || len(res.Findings) != 1 {
		t.Fatalf("scan = %+v", res)
	}
	f := res.Findings[0]
	if f.File != FlawFile || f.Line != FlawLine || f.Category != "injection" || f.Evidence[0] != Flaw {
		t.Errorf("finding = %+v", f)
	}
	fixed := scan.ProposeFix(ctx, c, scan.FixRequest{Finding: f, Content: apiHandlers, Budget: 1 << 20,
		Count: func(s string) int { return len(s) }})
	if fixed.Err != nil || fixed.Fix.Status != scan.FixProposed || fixed.Fix.Line != FlawLine || fixed.Fix.Replacement != Flaw+" // fixed" {
		t.Errorf("fix = %+v", fixed)
	}
	if got := fix("no finding"); got["line"] != 0 || got["hint"] == "" {
		t.Errorf("fix without a finding = %v, want a hint alone", got)
	}
	if v := verdicts(`{"id":1,"evidence":["a"]}` + "\nnoise\n{\"id\":"); len(v) != 1 {
		t.Errorf("verdicts = %v", v)
	}
	if _, err := answer("other", "", false); err == nil {
		t.Error("unknown schema answered")
	}
	found := findings("## File: a.go\n" + render(FlawIDOR) + "## File: b.go\n" + render("\t"+idorRead+"\n\tcheck()\n\t"+idorUse+"\n"))
	if len(found) != 1 || found[0].(map[string]any)["file"] != "a.go" || found[0].(map[string]any)["end_line"] != 2 {
		t.Errorf("findings = %v, want a.go's lines 1 to 2 alone", found)
	}
	const cand = `{"id":1,"file":"a.go","category":"auth_bypass","evidence":["x"]}` + "\n## File: a.go\n"
	for body, want := range map[string]string{FlawIDOR: scan.VerdictCritical,
		"\t" + idorRead + "\n\tcheck()\n\t" + idorUse + "\n": scan.VerdictDropped} {
		if v := verdicts(cand + render(body)); len(v) != 1 || v[0].(map[string]any)["verdict"] != want {
			t.Errorf("verdicts on %q = %v, want %s", body, v, want)
		}
	}
	resp, err := http.Post(e.srv.URL+"/v1/chat/completions", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no key = %d", resp.StatusCode)
	}
}

// render numbers body's lines the way the scan prompt shows them.
func render(body string) string {
	var b strings.Builder
	for i, line := range strings.Split(body, "\n") {
		b.WriteString(padLeft(i+1) + "  " + line + "\n")
	}
	return b.String()
}

func padLeft(n int) string {
	s := itoa(n)
	return strings.Repeat(" ", max(0, 5-len(s))) + s
}

func TestNewErrors(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("New without Dir")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Dir: file, GitBin: gittest.Bin(t)}); err == nil {
		t.Error("New on a file")
	}
	// Seeds already on disk are kept.
	dir := t.TempDir()
	a, err := New(Options{Dir: dir, GitBin: gittest.Bin(t), Seeds: DefaultSeeds()[:1]})
	if err != nil {
		t.Fatal(err)
	}
	head1, _ := a.head(filepath.Join(dir, "shop", SeedVulnerable+".git"), "main")
	b, err := New(Options{Dir: dir, GitBin: gittest.Bin(t), Seeds: DefaultSeeds()[:1]})
	if err != nil {
		t.Fatal(err)
	}
	if head2, _ := b.head(filepath.Join(dir, "shop", SeedVulnerable+".git"), "main"); head2 != head1 {
		t.Error("a reseed rewrote the repository")
	}
}
