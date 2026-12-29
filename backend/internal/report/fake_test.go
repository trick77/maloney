package report

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/store"
)

// fakeBB is an in-memory Bitbucket: branches with heads, PRs by branch,
// posted comments. failComment makes PostPRComment fail for comments whose
// text contains the string.
type fakeBB struct {
	mu          sync.Mutex
	defaultRef  string
	branches    map[string]string // name -> head
	prs         []fakePR
	comments    []fakeComment
	edits       []fakeEdit
	created     []forge.NewPR
	reviewers   []string
	refuseRevs  bool
	failComment string
	// failStatus is the status a failed comment answers; 0 is 500.
	failStatus int
	// failPRState, when set, is the error PRState answers.
	failPRState error
	nextID      int
	calls       []string
}

type fakePR struct {
	id     int
	branch string
	state  string
}

type fakeComment struct {
	id   int
	prID int
	text string
}

type fakeEdit struct {
	branch, path, source, message string
	content                       string
}

func newFakeBB() *fakeBB {
	return &fakeBB{
		defaultRef: "refs/heads/main",
		branches:   map[string]string{"main": "head0000000000000000"},
		reviewers:  []string{"alice", "maloney-bot", "bob"},
		nextID:     100,
	}
}

func (b *fakeBB) call(s string) {
	b.calls = append(b.calls, s)
}

func (b *fakeBB) RepoInfo(_ context.Context, project, repo string) (forge.Repo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call("RepoInfo")
	return forge.Repo{ID: 7, Slug: repo, Project: project}, nil
}

func (b *fakeBB) DefaultBranch(context.Context, string, string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call("DefaultBranch")
	return b.defaultRef, nil
}

func (b *fakeBB) BranchHead(_ context.Context, _, _, branch string) (string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call("BranchHead " + branch)
	h, ok := b.branches[branch]
	return h, ok, nil
}

func (b *fakeBB) CreateBranch(_ context.Context, _, _, name, start string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call("CreateBranch " + name)
	if _, ok := b.branches[name]; ok {
		return &forge.StatusError{Method: "POST", Path: "/branches", Status: http.StatusConflict}
	}
	b.branches[name] = start
	return nil
}

func (b *fakeBB) DeleteBranch(_ context.Context, _, _, name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call("DeleteBranch " + name)
	if _, ok := b.branches[name]; !ok {
		return &forge.StatusError{Method: "DELETE", Path: "/branches", Status: http.StatusNotFound}
	}
	delete(b.branches, name)
	return nil
}

func (b *fakeBB) EditFile(_ context.Context, _, _, branch, path, source, message string, content []byte) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call("EditFile " + path)
	b.edits = append(b.edits, fakeEdit{branch, path, source, message, string(content)})
	b.nextID++
	commit := fmt.Sprintf("marker%d", b.nextID)
	b.branches[branch] = commit
	return commit, nil
}

func (b *fakeBB) DefaultReviewers(_ context.Context, _, _ string, repoID int, from, to string) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call(fmt.Sprintf("DefaultReviewers %d %s %s", repoID, from, to))
	return b.reviewers, nil
}

func (b *fakeBB) CreatePR(_ context.Context, _, _ string, pr forge.NewPR) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call("CreatePR " + pr.FromBranch)
	if b.refuseRevs && len(pr.Reviewers) > 0 {
		return 0, &forge.StatusError{Method: "POST", Path: "/pull-requests", Status: http.StatusBadRequest}
	}
	b.created = append(b.created, pr)
	b.nextID++
	b.prs = append(b.prs, fakePR{id: b.nextID, branch: pr.FromBranch, state: "OPEN"})
	return b.nextID, nil
}

func (b *fakeBB) PRState(_ context.Context, _, _ string, prID int) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call(fmt.Sprintf("PRState %d", prID))
	if b.failPRState != nil {
		return "", b.failPRState
	}
	for _, p := range b.prs {
		if p.id == prID {
			return p.state, nil
		}
	}
	return "", &forge.StatusError{Method: "GET", Path: "/pull-requests", Status: http.StatusNotFound}
}

func (b *fakeBB) PRByBranch(_ context.Context, _, _, branch string) (int, string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call("PRByBranch " + branch)
	for i := len(b.prs) - 1; i >= 0; i-- {
		if b.prs[i].branch == branch {
			return b.prs[i].id, b.prs[i].state, true, nil
		}
	}
	return 0, "", false, nil
}

func (b *fakeBB) PostPRComment(_ context.Context, _, _ string, prID int, text string) (int, int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.call(fmt.Sprintf("PostPRComment %d", prID))
	if b.failComment != "" && strings.Contains(text, b.failComment) {
		return 0, 0, &forge.StatusError{Method: "POST", Path: "/comments",
			Status: cmp.Or(b.failStatus, http.StatusInternalServerError)}
	}
	b.nextID++
	b.comments = append(b.comments, fakeComment{id: b.nextID, prID: prID, text: text})
	return b.nextID, 0, nil
}

func (b *fakeBB) BrowseURL(project, repo, path, at string, line int) string {
	return fmt.Sprintf("https://bb.test/projects/%s/repos/%s/browse/%s?at=%s#%d", project, repo, path, at, line)
}

func (b *fakeBB) BotUsername() string { return "maloney-bot" }

// writes are the calls that change something on Bitbucket.
func (b *fakeBB) writes() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, c := range b.calls {
		for _, p := range []string{"CreateBranch", "DeleteBranch", "EditFile", "CreatePR", "PostPRComment"} {
			if strings.HasPrefix(c, p) {
				out = append(out, c)
			}
		}
	}
	return out
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

// t0 is the tests' now; date is its report day in the local zone the tests
// run in, as Report computes it.
var (
	t0   = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	date = t0.Local().Format("2006-01-02")
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return db
}

func testTeam(lang config.Lang) *config.Team {
	return &config.Team{Slug: "red", Language: lang}
}

func deps(db *sql.DB, bb Forge) Deps {
	return Deps{
		DB:    db,
		Forge: func(*config.Team) (Forge, error) { return bb, nil },
		Clock: fixedClock{t0},
	}
}

// newScan inserts a scan of P/r for team red at commit and ends it, so the
// next one can start.
func newScan(t *testing.T, db *sql.DB, commit string) int64 {
	t.Helper()
	return newScanAt(t, db, commit, t0)
}

// newScanAt is newScan at another time than t0: after the reports before it,
// as the scan a finding was posted under is told by the time.
func newScanAt(t *testing.T, db *sql.DB, commit string, at time.Time, fixed ...int64) int64 {
	t.Helper()
	id, err := store.InsertScan(t.Context(), db, store.NewScan{
		TeamSlug: "red", Project: "P", Repo: "r", Branch: "main", CommitID: commit, OrderHash: "h", FilesTotal: 1, Fixed: fixed,
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EndScan(t.Context(), db, id, store.ScanCompleted, "", at); err != nil {
		t.Fatal(err)
	}
	return id
}

// finding is a critical finding of scan in file with one evidence line.
func finding(scanID int64, file, headline, evidence string) store.Finding {
	reason := "critical"
	return store.Finding{
		ScanID: scanID, TeamSlug: "red", Project: "P", Repo: "r", Day: "2026-12-14",
		File: file, Line: 10, EndLine: 12, Category: "injection",
		Headline: headline, Explanation: "User input reaches the query.", Attack: "Send a crafted id.",
		Evidence: []string{evidence}, EvidenceHashes: []string{"h:" + file + ":" + evidence},
		Fingerprint: "fp", Status: store.FindingCritical, JudgeReason: &reason,
		Proof: []string{evidence},
	}
}

func insert(t *testing.T, db *sql.DB, fs ...store.Finding) []int64 {
	t.Helper()
	ids, err := store.InsertFindings(t.Context(), db, fs)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (UPDATE_GOLDEN=1 writes it)", name, err)
	}
	if got != string(want) {
		t.Errorf("%s differs:\n%s\n---want---\n%s", name, got, want)
	}
}
