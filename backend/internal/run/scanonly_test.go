package run

import (
	"testing"
	"time"

	"github.com/trick77/maloney/internal/store"
)

// A scan-only team beside one that reports, on one Runner with one Reporter:
// it is never told of the scan-only team's scans, and nothing of that team
// waits for a report PR. The repos take their turns at one a day, a new commit
// is scanned, and what it fixed is resolved.
func TestScanOnlyTeam(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxReposPerDay = 1
	a := e.addRepo("PRJ", "a", goFiles(2))
	e.addRepo("PRJ", "b", goFiles(1))
	e.addRepo("OTHER", "c", goFiles(1))
	tm := team("quiet", whole("PRJ"))
	tm.ScanOnly = true
	// A claim left under its slug adds nothing: d is never scanned.
	e.addRepo("LEFT", "d", goFiles(1))
	e.claim("quiet", whole("LEFT"))
	r := e.runner()

	e.runDay(r, tm, day1)
	if got := e.scannedRepos("quiet"); !equalRepos(got, "a") {
		t.Fatalf("day 1 scans = %v, want a", got)
	}
	if got := e.dayOutcome("quiet", day1); got != store.DayRepoLimit {
		t.Errorf("day 1 outcome = %q, want %q", got, store.DayRepoLimit)
	}
	first := e.lastScan("quiet", "PRJ", "a")
	if first.Status != store.ScanCompleted || first.ReportedAt != nil {
		t.Errorf("day 1's scan = %+v, want completed, not reported", first)
	}
	if open, err := store.OpenFindings(t.Context(), e.db, "quiet", "PRJ", "a"); err != nil || len(open) != 2 {
		t.Fatalf("open after day 1 = %+v, %v; want 2", open, err)
	}
	// A declined report PR a reporting past left behind: nobody asks the forge
	// whether it is open again.
	id, err := store.InsertPR(t.Context(), e.db, store.NewPR{TeamSlug: "quiet", Project: "PRJ", Repo: "a", Branch: "x",
		CommitID: a.head}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPRState(t.Context(), e.db, id, store.PRDeclined, time.Now()); err != nil {
		t.Fatal(err)
	}

	e.commit(a, "f01.go", "package main\n")
	e.runDay(r, tm, day2)
	e.runDay(r, tm, day3)
	if got := e.scannedRepos("quiet"); !equalRepos(got, "a", "b", "a") {
		t.Fatalf("scans = %v, want a, b and a again at its new commit", got)
	}
	open, err := store.OpenFindings(t.Context(), e.db, "quiet", "PRJ", "a")
	if err != nil || len(open) != 1 || open[0].File != "f02.go" {
		t.Errorf("open after the fix = %+v, %v; want f02.go's alone", open, err)
	}

	// Nothing new: no repo is left to scan, however often the day comes.
	const day4 = "2026-12-17"
	e.runDay(r, tm, day4)
	if got := e.scannedRepos("quiet"); len(got) != 3 {
		t.Errorf("scans after a day without a commit = %v, want no new one", got)
	}
	if got := e.dayOutcome("quiet", day4); got != store.DayNothingToScan {
		t.Errorf("day 4 outcome = %q, want %q", got, store.DayNothingToScan)
	}
	if n := len(e.reporter.counts()) + e.reporter.settleCalls() + e.reporter.reopenCalls(); n != 0 {
		t.Errorf("the reporter was asked %d times, want never", n)
	}

	e.runDay(r, team("loud", whole("OTHER")), day1)
	if s := e.lastScan("loud", "OTHER", "c"); s.ReportedAt == nil || e.reporter.counts()[s.ID] != 1 {
		t.Errorf("the other team's scan = %+v, want reported once", s)
	}
}
