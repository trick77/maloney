package report

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// capDeps are deps with a comment cap of max.
func capDeps(db *sql.DB, bb Forge, maxComments int) Deps {
	d := deps(db, bb)
	d.MaxCommentsPerPR = maxComments
	return d
}

// distinct are n findings of scan in files f0.go, f1.go, …: none overlaps
// another. Headlines are "finding 0", "finding 1", ….
func distinct(scanID int64, n int) []store.Finding {
	var out []store.Finding
	for i := range n {
		out = append(out, finding(scanID, fmt.Sprintf("f%d.go", i), fmt.Sprintf("finding %d", i), fmt.Sprintf("line %d", i)))
	}
	return out
}

func mustReport(t *testing.T, d Deps, scanID int64) Result {
	t.Helper()
	res, err := Report(t.Context(), d, testTeam(config.EN), scanID)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// settled reports whether the report of P/r's last scan is settled.
func settled(t *testing.T, db *sql.DB) bool {
	t.Helper()
	s, err := store.LastScan(t.Context(), db, "red", "P", "r")
	if err != nil || s == nil {
		t.Fatalf("last scan = %+v, %v", s, err)
	}
	ok, err := store.ReportSettled(t.Context(), db, "red", "P", "r", s.CommitID)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// headlines are the posted comments' headlines in posting order, of PR
// prID only when prID is not 0.
func (b *fakeBB) headlines(prID int) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, c := range b.comments {
		if prID != 0 && c.prID != prID {
			continue
		}
		first, _, _ := strings.Cut(c.text, "\n")
		out = append(out, strings.Trim(first, "*"))
	}
	return out
}

// The cap holds per PR across Report calls, and the rest follows PR by PR:
// the first PR takes the oldest max findings and says the rest follows; a
// second call on the full PR posts nothing and opens nothing; once the PR is
// declined the next call opens a new PR holding exactly the rest, none of
// the first batch, and the scan is settled.
func TestCapChain(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := capDeps(db, bb, 3)
	scanID := newScan(t, db, commit)
	insert(t, db, distinct(scanID, 5)...)

	res := mustReport(t, d, scanID)
	if res != (Result{Opened: true, Posted: 3, Left: 2}) {
		t.Errorf("first report = %+v", res)
	}
	first := *livePR(t, db).PRID
	if got := bb.headlines(first); strings.Join(got, ",") != "finding 0,finding 1,finding 2" {
		t.Errorf("first PR comments = %v, want the oldest three in order", got)
	}
	if desc := bb.created[0].Description; !strings.Contains(desc, "found 5 critical findings") ||
		!strings.Contains(desc, "This pull request holds 3 of these 5 findings. The rest follows in a further pull request") {
		t.Errorf("first PR description = %s", desc)
	}
	if settled(t, db) {
		t.Error("settled with two findings never posted")
	}

	before := len(bb.writes())
	res = mustReport(t, d, scanID)
	if res != (Result{Left: 2}) {
		t.Errorf("report on the full PR = %+v, want nothing but the two left", res)
	}
	if w := bb.writes(); len(w) != before {
		t.Errorf("report on the full PR wrote %v", w[before:])
	}

	bb.prs[0].state = "DECLINED"
	res = mustReport(t, d, scanID)
	if res != (Result{Opened: true, Posted: 2}) {
		t.Errorf("report after the decline = %+v", res)
	}
	if len(bb.created) != 2 {
		t.Fatalf("PRs created = %d, want 2", len(bb.created))
	}
	second := *livePR(t, db).PRID
	if got := bb.headlines(second); strings.Join(got, ",") != "finding 3,finding 4" {
		t.Errorf("second PR comments = %v, want exactly the rest", got)
	}
	if n := len(bb.headlines(0)); n != 5 {
		t.Errorf("comments overall = %d, want 5: none of the first batch again", n)
	}
	if desc := bb.created[1].Description; !strings.Contains(desc, "found 2 critical findings") ||
		strings.Contains(desc, "further pull request") {
		t.Errorf("second PR description = %s", desc)
	}
	if !settled(t, db) {
		t.Error("not settled with every finding posted")
	}
}

// A finding overlapping one the full PR holds takes no slot: it is linked
// beyond the cap, while a new one is left.
func TestCapLinksBeyondCap(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := capDeps(db, bb, 1)
	first := newScan(t, db, commit)
	insert(t, db, finding(first, "a.go", "first", "q := a + b"))
	mustReport(t, d, first)

	second := newScan(t, db, "c2")
	ids := insert(t, db, finding(second, "a.go", "first again", "q := a + b"), finding(second, "c.go", "new one", "eval(x)"))
	res := mustReport(t, d, second)
	if res != (Result{Linked: 1, Left: 1}) {
		t.Errorf("report = %+v, want one linked, one left", res)
	}
	rep := reported(t, db, second)
	if rep[ids[0]] == nil || *rep[ids[0]] != int64(bb.comments[0].id) || rep[ids[1]] != nil {
		t.Errorf("reported = %v, want the overlap linked to the first comment, the new one not", rep)
	}
	if len(bb.comments) != 1 {
		t.Errorf("comments = %d, want 1", len(bb.comments))
	}
}

// A cap above the findings changes nothing: every finding posted, the
// description without the capped paragraph. A cap of 0 in Deps is the
// default.
func TestCapAboveFindings(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	scanID := newScan(t, db, commit)
	insert(t, db, distinct(scanID, 2)...)
	res := mustReport(t, capDeps(db, bb, 10), scanID)
	if res != (Result{Opened: true, Posted: 2}) {
		t.Errorf("report = %+v", res)
	}
	if desc := bb.created[0].Description; strings.Contains(desc, "further pull request") {
		t.Errorf("description = %s", desc)
	}
	if !settled(t, db) {
		t.Error("not settled")
	}

	db = openTestDB(t)
	bb = newFakeBB()
	scanID = newScan(t, db, commit)
	insert(t, db, distinct(scanID, config.DefaultScanMaxComments+1)...)
	if res := mustReport(t, capDeps(db, bb, 0), scanID); res.Posted != config.DefaultScanMaxComments || res.Left != 1 {
		t.Errorf("report with no cap set = %+v, want the default cap", res)
	}
}

// A comment that fails holds no slot: the next finding is posted in its
// place. The failed one stays unreported; the full PR takes nothing more,
// and once it is declined the next PR holds just the failed one.
func TestCapFailedComment(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := capDeps(db, bb, 2)
	scanID := newScan(t, db, commit)
	insert(t, db, distinct(scanID, 3)...)
	bb.failComment = "**finding 0**"

	res := mustReport(t, d, scanID)
	if res != (Result{Opened: true, Posted: 2, Failed: 1}) {
		t.Errorf("report = %+v", res)
	}
	first := *livePR(t, db).PRID
	if got := bb.headlines(first); strings.Join(got, ",") != "finding 1,finding 2" {
		t.Errorf("comments = %v, want findings 1 and 2", got)
	}

	bb.failComment = ""
	before := len(bb.writes())
	if res := mustReport(t, d, scanID); res != (Result{Left: 1}) {
		t.Errorf("call on the full PR = %+v, want the failed one left", res)
	}
	if w := bb.writes(); len(w) != before {
		t.Errorf("call on the full PR wrote %v", w[before:])
	}

	bb.prs[0].state = "DECLINED"
	if res := mustReport(t, d, scanID); res != (Result{Opened: true, Posted: 1}) {
		t.Errorf("call after the decline = %+v", res)
	}
	if got := bb.headlines(*livePR(t, db).PRID); strings.Join(got, ",") != "finding 0" {
		t.Errorf("second PR comments = %v, want the failed one only", got)
	}
	if !settled(t, db) {
		t.Error("not settled with every finding posted")
	}
}

// With a cap of 1, a comment Bitbucket refuses every time does not keep the
// PR empty: the next finding fills it. A PR opened for nothing but refused
// comments is an error with Opened set, and stays the live PR: the next
// call posts into it and opens no other.
func TestCapRefusedCommentCapOne(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := capDeps(db, bb, 1)
	scanID := newScan(t, db, commit)
	insert(t, db, distinct(scanID, 2)...)
	bb.failComment = "**finding 0**"

	if res := mustReport(t, d, scanID); res != (Result{Opened: true, Posted: 1, Failed: 1}) {
		t.Errorf("report = %+v", res)
	}
	if got := bb.headlines(0); strings.Join(got, ",") != "finding 1" {
		t.Errorf("comments = %v, want finding 1", got)
	}

	bb.prs[0].state = "DECLINED"
	res, err := Report(t.Context(), d, testTeam(config.EN), scanID)
	if err == nil || res != (Result{Opened: true, Failed: 1}) {
		t.Errorf("report of the refused one alone = %+v, %v; want an error with the PR opened", res, err)
	}
	live := livePR(t, db)
	if live == nil || live.PRID == nil || *live.PRID != bb.prs[1].id {
		t.Fatalf("live PR = %+v, want the one just opened", live)
	}

	bb.failComment = ""
	if res := mustReport(t, d, scanID); res != (Result{Posted: 1}) || len(bb.created) != 2 {
		t.Errorf("next call = %+v, PRs %d; want the refused one posted into the open PR", res, len(bb.created))
	}
	if !settled(t, db) {
		t.Error("not settled")
	}
}

// A comment Bitbucket refuses as a bad request every time is given up at
// the third refusal (logged at ERROR, without the finding's text): it is no
// longer posted, opens no further PR once the one holding nothing else is
// declined, and the scan settles.
func TestCapCommentGivenUp(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := capDeps(db, bb, 1)
	var logs bytes.Buffer
	d.Log = slog.New(slog.NewTextHandler(&logs, nil))
	scanID := newScan(t, db, commit)
	ids := insert(t, db, distinct(scanID, 2)...)
	bb.failComment, bb.failStatus = "**finding 0**", http.StatusBadRequest

	if res := mustReport(t, d, scanID); res != (Result{Opened: true, Posted: 1, Failed: 1}) {
		t.Errorf("first report = %+v", res)
	}
	bb.prs[0].state = "DECLINED"
	if res, err := Report(t.Context(), d, testTeam(config.EN), scanID); err == nil || res != (Result{Opened: true, Failed: 1}) {
		t.Errorf("report of the refused one alone = %+v, %v; want an error with the PR opened", res, err)
	}
	if strings.Contains(logs.String(), "finding_comment_given_up") {
		t.Fatalf("given up after two refusals:\n%s", logs.String())
	}
	if res, err := Report(t.Context(), d, testTeam(config.EN), scanID); err == nil || res != (Result{Failed: 1}) {
		t.Errorf("third refusal = %+v, %v; want it failed into the live PR", res, err)
	}
	var given []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "msg=finding_comment_given_up") {
			given = append(given, line)
		}
	}
	if len(given) != 1 || !strings.Contains(given[0], "level=ERROR") ||
		!strings.Contains(given[0], fmt.Sprintf("finding=%d", ids[0])) || !strings.Contains(given[0], "file=f0.go") ||
		strings.Contains(given[0], "finding 0") || strings.Contains(given[0], "line 0") {
		t.Errorf("given-up lines = %q, want one ERROR with id and file, no finding text", given)
	}
	if !settled(t, db) {
		t.Error("not settled with the refused finding given up")
	}
}

// A scan whose only finding left is given up opens no PR once the one
// holding it is declined: nothing to post.
func TestCapGivenUpOpensNothing(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	scanID := newScan(t, db, commit)
	insert(t, db, distinct(scanID, 1)...)
	bb.failComment, bb.failStatus = "**finding 0**", http.StatusUnprocessableEntity
	for range store.MaxCommentFailures {
		_, _ = Report(t.Context(), d, testTeam(config.EN), scanID)
	}
	if len(bb.created) != 1 || !settled(t, db) {
		t.Fatalf("PRs = %d, settled %v; want the one PR, settled", len(bb.created), settled(t, db))
	}
	bb.prs[0].state = "DECLINED"
	before := len(bb.writes())
	if res := mustReport(t, d, scanID); res != (Result{}) {
		t.Errorf("report after the give-up = %+v, want nothing", res)
	}
	if w := bb.writes(); len(w) != before || len(bb.created) != 1 {
		t.Errorf("report after the give-up wrote %v, PRs %d; want nothing", w[before:], len(bb.created))
	}
}

// Only a refusal of the request counts against the finding: a 5xx, a refused
// token or a rate limit says nothing about it, and three of them give
// nothing up.
func TestCommentFailuresCountRefusalsOnly(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusRequestTimeout, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			db := openTestDB(t)
			bb := newFakeBB()
			d := deps(db, bb)
			scanID := newScan(t, db, commit)
			insert(t, db, distinct(scanID, 1)...)
			bb.failComment, bb.failStatus = "**finding 0**", status
			for range store.MaxCommentFailures {
				_, _ = Report(t.Context(), d, testTeam(config.EN), scanID)
			}
			fs, err := store.UnreportedCritical(t.Context(), db, "red", "P", "r", commit)
			if err != nil || len(fs) != 1 || fs[0].CommentFailures != 0 {
				t.Errorf("findings to post = %+v, %v; want the finding, no failure counted", fs, err)
			}
		})
	}
}

// A full report PR declined (the webhook closes its row) and reopened in
// Bitbucket, which sends no event for it, gets no second PR beside it: the
// next call finds it open again and posts nothing into the full PR; with
// room under the cap it posts into it, up to the cap.
func TestCapReopenedPR(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	scanID := newScan(t, db, commit)
	insert(t, db, distinct(scanID, 5)...)
	mustReport(t, capDeps(db, bb, 2), scanID)
	row := livePR(t, db)
	if err := store.SetPRState(t.Context(), db, row.ID, store.PRDeclined, t0); err != nil {
		t.Fatal(err)
	}

	before := len(bb.writes())
	if res := mustReport(t, capDeps(db, bb, 2), scanID); res != (Result{Left: 3}) {
		t.Errorf("report after the reopen = %+v, want nothing posted, three left", res)
	}
	if w := bb.writes(); len(w) != before {
		t.Errorf("report after the reopen wrote %v", w[before:])
	}
	if live := livePR(t, db); live == nil || live.ID != row.ID {
		t.Fatalf("live PR = %+v, want row %d open again", live, row.ID)
	}

	if res := mustReport(t, capDeps(db, bb, 3), scanID); res != (Result{Posted: 1, Left: 2}) {
		t.Errorf("report with room for one = %+v", res)
	}
	if got := bb.headlines(*row.PRID); strings.Join(got, ",") != "finding 0,finding 1,finding 2" {
		t.Errorf("PR comments = %v", got)
	}
	if len(bb.created) != 1 {
		t.Errorf("PRs created = %d, want 1", len(bb.created))
	}
}

// A gate that refuses keeps a call from opening a PR: nothing is written,
// the findings are left. Posting into a live PR never asks it.
func TestGateHoldsOpen(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := capDeps(db, bb, 2)
	scanID := newScan(t, db, commit)
	insert(t, db, distinct(scanID, 3)...)
	asked := 0
	refuse := func(context.Context) bool { asked++; return false }

	res, err := Gated(t.Context(), d, testTeam(config.EN), scanID, refuse)
	if err != nil || res != (Result{Left: 3}) || asked != 1 {
		t.Errorf("refused report = %+v, %v, asked %d; want three left, asked once", res, err, asked)
	}
	if w := bb.writes(); len(w) != 0 {
		t.Errorf("refused report wrote %v", w)
	}

	mustReport(t, capDeps(db, bb, 1), scanID)
	res, err = Gated(t.Context(), d, testTeam(config.EN), scanID, refuse)
	if err != nil || res != (Result{Posted: 1, Left: 1}) || asked != 1 {
		t.Errorf("report into the live PR = %+v, %v, asked %d; want one posted, the gate not asked", res, err, asked)
	}
}

// A new PR takes a finding linked to one posted before it in the same call
// without a slot, and its description counts it among those it holds.
func TestCapCountsLinksAtOpen(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	scanID := newScan(t, db, commit)
	insert(t, db, finding(scanID, "a.go", "one", "x"), finding(scanID, "a.go", "one again", "x"),
		finding(scanID, "b.go", "two", "y"), finding(scanID, "c.go", "three", "z"))
	res := mustReport(t, capDeps(db, bb, 2), scanID)
	if res != (Result{Opened: true, Posted: 2, Linked: 1, Left: 1}) {
		t.Errorf("report = %+v", res)
	}
	if desc := bb.created[0].Description; !strings.Contains(desc, "holds 3 of these 4 findings") {
		t.Errorf("description = %s", desc)
	}
}

// A retry after the PR closed with one finding never posted (its comment
// failed) reports only that one: the finding posted before is left out of
// the new PR, the scan settles.
func TestNeverPostedFirst(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	scanID := newScan(t, db, commit)
	insert(t, db, finding(scanID, "a.go", "flaky", "y"), finding(scanID, "b.go", "fine", "z"))
	bb.failComment = "**flaky**"
	mustReport(t, d, scanID)
	bb.failComment = ""
	bb.prs[0].state = "DECLINED"

	if res := mustReport(t, d, scanID); res != (Result{Opened: true, Posted: 1}) {
		t.Errorf("retry = %+v", res)
	}
	second := *livePR(t, db).PRID
	if got := bb.headlines(second); strings.Join(got, ",") != "flaky" {
		t.Errorf("new PR comments = %v, want only the never posted one", got)
	}
	if desc := bb.created[1].Description; !strings.Contains(desc, "found 1 critical finding in") {
		t.Errorf("new PR description = %s", desc)
	}
	if !settled(t, db) {
		t.Error("not settled")
	}
}
