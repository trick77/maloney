package report

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

var day = BranchPrefix + date

func livePR(t *testing.T, db store.Querier) *store.PR {
	t.Helper()
	p, err := store.LivePR(t.Context(), db, "red", "P", "r")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func reported(t *testing.T, db store.Querier, scanID int64) map[int64]*int64 {
	t.Helper()
	fs, err := store.ScanFindings(t.Context(), db, scanID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[int64]*int64{}
	for _, f := range fs {
		out[f.ID] = f.CommentID
	}
	return out
}

func TestNothingToPost(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	scanID := newScan(t, db, commit)
	nc := finding(scanID, "a.go", "not critical", "x")
	nc.Status = store.FindingNotCritical
	insert(t, db, nc)
	if _, err := Report(t.Context(), deps(db, bb), testTeam(config.EN), scanID); err != nil {
		t.Fatal(err)
	}
	if w := bb.writes(); len(w) != 0 {
		t.Errorf("writes with nothing to post: %v", w)
	}
	if p := livePR(t, db); p != nil {
		t.Errorf("PR row with nothing to post: %+v", p)
	}
}

func TestOpenPostAndRepeat(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	var logs bytes.Buffer
	d := deps(db, bb)
	d.Log = slog.New(slog.NewTextHandler(&logs, nil))
	scanID := newScan(t, db, commit)
	ids := insert(t, db, finding(scanID, "a.go", "first", "q := a + b"), finding(scanID, "b.go", "second", "exec(cmd)"))
	r := New(d)
	if _, err := r.Report(t.Context(), testTeam(config.EN), scanID, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"CreateBranch " + day, "EditFile .maloney/security-scan-" + date + "-1.md",
		"CreatePR " + day, "PostPRComment 102", "PostPRComment 102"}
	if got := bb.writes(); !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
	if bb.branches[day] == "" || bb.edits[0].source != "" || bb.edits[0].branch != day {
		t.Errorf("branch/marker: %v %+v", bb.branches, bb.edits)
	}
	pr := bb.created[0]
	if pr.ToBranch != "main" || pr.Title != "Security scan findings "+date ||
		!slices.Equal(pr.Reviewers, []string{"alice", "bob"}) || !strings.Contains(pr.Description, "2 critical findings") {
		t.Errorf("PR = %+v", pr)
	}
	if strings.Contains(pr.Description, "first") {
		t.Error("PR description carries finding text")
	}
	p := livePR(t, db)
	if p == nil || p.State != store.PROpen || p.PRID == nil || *p.PRID != 102 || p.Branch != day ||
		p.CommitID != "head0000000000000000" {
		t.Fatalf("live PR = %+v", p)
	}
	rep := reported(t, db, scanID)
	if rep[ids[0]] == nil || *rep[ids[0]] != 103 || rep[ids[1]] == nil || *rep[ids[1]] != 104 {
		t.Errorf("reported = %v", rep)
	}
	if !strings.Contains(bb.comments[0].text, "**first**") || !strings.Contains(bb.comments[0].text, "`false positive`") {
		t.Errorf("comment = %s", bb.comments[0].text)
	}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if !strings.Contains(line, "team=red") {
			t.Errorf("log line without team=: %s", line)
		}
	}

	// Called again for the same scan: nothing new is written.
	before := len(bb.writes())
	if _, err := r.Report(t.Context(), testTeam(config.EN), scanID, nil); err != nil {
		t.Fatal(err)
	}
	if w := bb.writes(); len(w) != before {
		t.Errorf("second call wrote %v", w[before:])
	}
}

// A second scan while the PR is live posts its new finding into the same
// PR; one overlapping a finding the PR holds is linked, not posted.
func TestSecondScanSamePR(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	first := newScan(t, db, commit)
	insert(t, db, finding(first, "a.go", "first", "q := a + b"))
	if _, err := Report(t.Context(), d, testTeam(config.DE), first); err != nil {
		t.Fatal(err)
	}
	second := newScan(t, db, "c2")
	ids := insert(t, db, finding(second, "a.go", "first again, other words", "q := a + b"),
		finding(second, "c.go", "new one", "eval(x)"))
	if _, err := Report(t.Context(), d, testTeam(config.DE), second); err != nil {
		t.Fatal(err)
	}
	if len(bb.created) != 1 {
		t.Errorf("%d PRs created, want 1", len(bb.created))
	}
	if len(bb.comments) != 2 || !strings.Contains(bb.comments[1].text, "**new one**") || bb.comments[1].prID != 102 {
		t.Errorf("comments = %+v", bb.comments)
	}
	rep := reported(t, db, second)
	if rep[ids[0]] == nil || *rep[ids[0]] != int64(bb.comments[0].id) {
		t.Errorf("overlapping finding not linked to the first comment: %v", rep)
	}
	if !strings.Contains(bb.comments[1].text, "`Fehlalarm`") || !strings.Contains(bb.comments[1].text, "Kategorie:") {
		t.Errorf("not German: %s", bb.comments[1].text)
	}
	before := len(bb.writes())
	if _, err := Report(t.Context(), d, testTeam(config.DE), second); err != nil {
		t.Fatal(err)
	}
	if len(bb.writes()) != before {
		t.Error("repeat call posted again")
	}
}

// A later scan's report posts what is still open from an earlier one, linked
// at the commit its line was read at; one found again is linked at the line
// and commit of the scan that saw it last. One comment each.
func TestReportOfEarlierScansFindings(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	first := newScan(t, db, "aaaaaaaaaaaa")
	ids := insert(t, db, finding(first, "a.go", "found again", "q := a + b"), finding(first, "b.go", "seen once", "eval(x)"))
	second := newScan(t, db, "bbbbbbbbbbbb")
	again := finding(second, "a.go", "found again", "q := a + b")
	again.Status, again.RepeatOf, again.Line, again.EndLine = store.FindingRepeat, &ids[0], 40, 40
	insert(t, db, again)
	third := newScan(t, db, "cccccccccccc")

	if res := mustReport(t, deps(db, bb), third); res != (Result{Opened: true, Posted: 2}) {
		t.Fatalf("report = %+v, want both findings posted once", res)
	}
	for i, want := range []struct{ headline, link, line string }{
		{"seen once", bb.BrowseURL("P", "r", "b.go", "aaaaaaaaaaaa", 10), "lines 10-12"},
		{"found again", bb.BrowseURL("P", "r", "a.go", "bbbbbbbbbbbb", 40), "line 40"},
	} {
		got := bb.comments[i].text
		if !strings.Contains(got, "**"+want.headline+"**") || !strings.Contains(got, want.link) || !strings.Contains(got, want.line) {
			t.Errorf("comment %d = %s\nwant %+v", i, got, want)
		}
	}
	if !settled(t, db) {
		t.Error("not settled with every finding posted")
	}

	// Declined: the next scan's report posts again what it did not find
	// fixed.
	bb.prs[0].state = "DECLINED"
	fourth := newScanAt(t, db, "dddddddddddd", t0.Add(time.Hour), ids[1:]...)
	mustReport(t, deps(db, bb), fourth)
	if got := bb.headlines(*livePR(t, db).PRID); strings.Join(got, ",") != "found again" {
		t.Errorf("second PR comments = %v, want the open one, not the fixed one", got)
	}
}

func TestExistingBranchGetsSuffix(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	bb.branches[day] = "old"
	bb.branches[day+"-2"] = "old"
	scanID := newScan(t, db, commit)
	insert(t, db, finding(scanID, "a.go", "x", "y"))
	if _, err := Report(t.Context(), deps(db, bb), testTeam(config.EN), scanID); err != nil {
		t.Fatal(err)
	}
	if p := livePR(t, db); p == nil || p.Branch != day+"-3" || bb.created[0].FromBranch != day+"-3" {
		t.Errorf("live = %+v, created = %+v", p, bb.created)
	}
}

// A crash after CreatePR but before SetPROpened: the PR Bitbucket has on the
// row's branch is adopted, nothing is opened again.
func TestStuckOpeningAdoptsPR(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	scanID := newScan(t, db, commit)
	insert(t, db, finding(scanID, "a.go", "x", "y"))
	if _, err := store.InsertPR(t.Context(), db, store.NewPR{TeamSlug: "red", Project: "P", Repo: "r",
		Branch: day, CommitID: "head"}, t0); err != nil {
		t.Fatal(err)
	}
	bb.branches[day] = "marker"
	bb.prs = append(bb.prs, fakePR{id: 55, branch: day, state: "OPEN"})
	if _, err := Report(t.Context(), deps(db, bb), testTeam(config.EN), scanID); err != nil {
		t.Fatal(err)
	}
	if want := []string{"PostPRComment 55"}; !slices.Equal(bb.writes(), want) {
		t.Errorf("writes = %v, want %v", bb.writes(), want)
	}
	if p := livePR(t, db); p == nil || p.State != store.PROpen || *p.PRID != 55 {
		t.Errorf("live = %+v", p)
	}
}

// A crash before Bitbucket had a PR: the row is cleared, the crashed
// attempt's branch deleted, and a new PR opened from scratch.
func TestStuckOpeningWithoutPRStartsOver(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	scanID := newScan(t, db, commit)
	insert(t, db, finding(scanID, "a.go", "x", "y"))
	stuck, err := store.InsertPR(t.Context(), db, store.NewPR{TeamSlug: "red", Project: "P", Repo: "r",
		Branch: day, CommitID: "head"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	bb.branches[day] = "head"
	if _, err := Report(t.Context(), deps(db, bb), testTeam(config.EN), scanID); err != nil {
		t.Fatal(err)
	}
	p := livePR(t, db)
	if p == nil || p.ID == stuck || p.Branch != day || p.State != store.PROpen {
		t.Fatalf("live = %+v", p)
	}
	if w := bb.writes(); len(w) < 2 || w[0] != "DeleteBranch "+day || w[1] != "CreateBranch "+day {
		t.Errorf("writes = %v", w)
	}
	old, err := store.PRByForgeID(t.Context(), db, "red", "P", "r", *p.PRID)
	if err != nil || old == nil || old.ID != p.ID {
		t.Errorf("new row by Bitbucket id = %+v, %v", old, err)
	}
	if len(bb.comments) != 1 || bb.comments[0].prID != *p.PRID {
		t.Errorf("comments = %+v", bb.comments)
	}
}

// A stuck row whose branch's PR was declined meanwhile is closed as declined.
func TestStuckOpeningWithDeclinedPR(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	scanID := newScan(t, db, commit)
	stuck, err := store.InsertPR(t.Context(), db, store.NewPR{TeamSlug: "red", Project: "P", Repo: "r",
		Branch: day, CommitID: "head"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	bb.branches[day] = "head"
	bb.prs = append(bb.prs, fakePR{id: 9, branch: day, state: "DECLINED"})
	// Nothing to post: the row is still settled, and nothing is opened.
	if _, err := Report(t.Context(), deps(db, bb), testTeam(config.EN), scanID); err != nil {
		t.Fatal(err)
	}
	if p := livePR(t, db); p != nil {
		t.Errorf("live = %+v", p)
	}
	p, err := store.PRByForgeID(t.Context(), db, "red", "P", "r", 9)
	if err != nil || p == nil || p.ID != stuck || p.State != store.PRDeclined {
		t.Errorf("row = %+v, %v", p, err)
	}
	if len(bb.writes()) != 0 {
		t.Errorf("writes = %v", bb.writes())
	}
}

// The live PR was declined on Bitbucket and the webhook missed it: the row
// is closed and the next commit's scan posts the findings into a new PR.
func TestLivePRClosedOnBitbucket(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	scanID := newScan(t, db, commit)
	insert(t, db, finding(scanID, "a.go", "x", "y"))
	if _, err := Report(t.Context(), d, testTeam(config.EN), scanID); err != nil {
		t.Fatal(err)
	}
	bb.prs[0].state = "DECLINED"
	mustReport(t, d, newScanAt(t, db, "c2", t0.Add(time.Hour)))
	if len(bb.created) != 2 || bb.created[1].FromBranch != day+"-2" {
		t.Fatalf("created = %+v", bb.created)
	}
	if len(bb.comments) != 2 || bb.comments[1].prID == bb.comments[0].prID {
		t.Errorf("comments = %+v", bb.comments)
	}
}

// The team declined the PR and changed nothing: a further scan of the same
// commit posts none of its findings again, only one never posted, alone. Once
// the commit is another, what is still open is posted again.
func TestDeclinedAtSameCommit(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	at := func(h int) time.Time {
		now := t0.Add(time.Duration(h) * time.Hour)
		d.Clock = fixedClock{now}
		return now
	}
	first := newScanAt(t, db, commit, at(0))
	old := insert(t, db, finding(first, "a.go", "declined", "q := a + b"))
	mustReport(t, d, first)
	bb.prs[0].state = "DECLINED"

	second := newScanAt(t, db, commit, at(1))
	before := len(bb.writes())
	if res := mustReport(t, d, second); res != (Result{}) || len(bb.writes()) != before {
		t.Errorf("same commit: report = %+v, wrote %v; want nothing", res, bb.writes()[before:])
	}
	if !settled(t, db) {
		t.Error("same commit: not settled with its one finding held back")
	}
	if open, err := store.OpenFindings(t.Context(), db, "red", "P", "r"); err != nil || len(open) != 1 || open[0].ID != old[0] {
		t.Errorf("open findings = %+v, %v; want the declined one", open, err)
	}

	third := newScanAt(t, db, commit, at(2))
	insert(t, db, finding(third, "b.go", "never posted", "eval(x)"))
	if res := mustReport(t, d, third); res != (Result{Opened: true, Posted: 1}) {
		t.Errorf("same commit, a new finding: report = %+v, want it posted alone", res)
	}
	if got := bb.headlines(*livePR(t, db).PRID); strings.Join(got, ",") != "never posted" {
		t.Errorf("second PR comments = %v", got)
	}
	if desc := bb.created[1].Description; !strings.Contains(desc, "found 1 critical finding in") {
		t.Errorf("second PR description = %s", desc)
	}
	bb.prs[1].state = "DECLINED"

	if res := mustReport(t, d, newScanAt(t, db, "c2", at(3))); res != (Result{Opened: true, Posted: 2}) || !settled(t, db) {
		t.Errorf("next commit: report = %+v, want both posted again, settled", res)
	}
}

// One comment fails: the rest is posted, no error, and the next call posts
// only the one that failed.
func TestFailedCommentRetried(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	scanID := newScan(t, db, commit)
	ids := insert(t, db, finding(scanID, "a.go", "flaky", "y"), finding(scanID, "b.go", "fine", "z"))
	bb.failComment = "**flaky**"
	if _, err := Report(t.Context(), d, testTeam(config.EN), scanID); err != nil {
		t.Fatalf("one failure of two: %v", err)
	}
	rep := reported(t, db, scanID)
	if rep[ids[0]] != nil || rep[ids[1]] == nil {
		t.Fatalf("reported = %v", rep)
	}
	bb.failComment = ""
	if _, err := Report(t.Context(), d, testTeam(config.EN), scanID); err != nil {
		t.Fatal(err)
	}
	if len(bb.comments) != 2 || !strings.Contains(bb.comments[1].text, "**flaky**") || len(bb.created) != 1 {
		t.Errorf("comments = %+v, PRs = %d", bb.comments, len(bb.created))
	}
}

func TestAllCommentsFail(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	scanID := newScan(t, db, commit)
	insert(t, db, finding(scanID, "a.go", "x", "y"))
	bb.failComment = "**"
	if _, err := Report(t.Context(), deps(db, bb), testTeam(config.EN), scanID); err == nil {
		t.Error("no error when nothing could be posted")
	}
}

func TestReviewersRefused(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	bb.refuseRevs = true
	scanID := newScan(t, db, commit)
	insert(t, db, finding(scanID, "a.go", "x", "y"))
	if _, err := Report(t.Context(), deps(db, bb), testTeam(config.EN), scanID); err != nil {
		t.Fatal(err)
	}
	if len(bb.created) != 1 || len(bb.created[0].Reviewers) != 0 {
		t.Errorf("created = %+v", bb.created)
	}
}

func TestOtherTeamsScan(t *testing.T) {
	db := openTestDB(t)
	scanID := newScan(t, db, commit)
	if _, err := Report(t.Context(), deps(db, newFakeBB()), &config.Team{Slug: "blue"}, scanID); err == nil {
		t.Error("reported another team's scan")
	}
}
