package run

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/store"
)

// scannedRepos are the repos of the team's scans, in scan order.
func (e *env) scannedRepos(teamSlug string) []string {
	e.t.Helper()
	var out []string
	for _, s := range e.scans(teamSlug) {
		out = append(out, s.Repo)
	}
	return out
}

func equalRepos(got []string, want ...string) bool { return slices.Equal(got, want) }

// The default of one repo a day: the first repo scanned ends the day with
// calls left; the next day takes the next repo.
func TestRepoLimitDefaultOne(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxReposPerDay = config.DefaultScanMaxRepos
	e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.dayOutcome("t1", day1); got != store.DayRepoLimit {
		t.Errorf("day 1 outcome = %q, want %q", got, store.DayRepoLimit)
	}
	if n := e.budgetUsed("t1", day1); n != 2 {
		t.Errorf("day 1 budget calls = %d, want a's profile and chunk only", n)
	}
	if got := e.scannedRepos("t1"); !equalRepos(got, "a") {
		t.Errorf("day 1 scans = %v, want a only", got)
	}

	e.runDay(e.runner(), tm, day2)
	if got := e.dayOutcome("t1", day2); got != store.DayRepoLimit {
		t.Errorf("day 2 outcome = %q, want %q", got, store.DayRepoLimit)
	}
	if got := e.scannedRepos("t1"); !equalRepos(got, "a", "b") {
		t.Errorf("day 2 scans = %v, want b next", got)
	}

	e.runDay(e.runner(), tm, day3)
	if got := e.dayOutcome("t1", day3); got != store.DayNothingToScan {
		t.Errorf("day 3 outcome = %q, want %q: both unchanged", got, store.DayNothingToScan)
	}
}

// Repos only skipped (a live report PR, an unchanged head) do not count: the
// rotation goes on to the next repo that needs a scan.
func TestRepoLimitSkippedNotCounted(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxReposPerDay = 1
	a := e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(1))
	c := e.addRepo("PRJ", "c", goFiles(1))
	e.addRepo("PRJ", "d", goFiles(1))
	tm := team("t1", whole("PRJ"))
	if _, err := store.InsertPR(t.Context(), e.db, store.NewPR{TeamSlug: "t1", Project: "PRJ", Repo: "a",
		Branch: "maloney/security-scan-" + day1, CommitID: a.head}, time.Now()); err != nil {
		t.Fatal(err)
	}

	e.runDay(e.runner(), tm, day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "b") {
		t.Fatalf("day 1 scans = %v, want b: a skipped for its live PR", got)
	}
	if got := e.dayOutcome("t1", day1); got != store.DayRepoLimit {
		t.Errorf("day 1 outcome = %q, want %q", got, store.DayRepoLimit)
	}

	// Days 2 and 3: c, then d, a skipped each time.
	e.runDay(e.runner(), tm, day2)
	e.runDay(e.runner(), tm, day3)
	if got := e.scannedRepos("t1"); !equalRepos(got, "b", "c", "d") {
		t.Errorf("scans = %v, want b, c, d, one a day", got)
	}
	// Day 4: a skipped, b (scanned longest ago) unchanged, c moved: c.
	e.commit(c, "f02.go", vulnFile("f02"))
	const day4 = "2026-12-17"
	e.runDay(e.runner(), tm, day4)
	if got := e.scannedRepos("t1"); !equalRepos(got, "b", "c", "d", "c") {
		t.Errorf("scans = %v, want c again past the unchanged b", got)
	}
	if got := e.dayOutcome("t1", day4); got != store.DayRepoLimit {
		t.Errorf("day 4 outcome = %q, want %q", got, store.DayRepoLimit)
	}
}

// A limit of two scans two repos in the day.
func TestRepoLimitTwo(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxReposPerDay = 2
	for _, slug := range []string{"a", "b", "c"} {
		e.addRepo("PRJ", slug, goFiles(1))
	}
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "a", "b") {
		t.Errorf("scans = %v, want a and b", got)
	}
	if got := e.dayOutcome("t1", day1); got != store.DayRepoLimit {
		t.Errorf("outcome = %q, want %q", got, store.DayRepoLimit)
	}
	if n := e.budgetUsed("t1", day1); n != 4 {
		t.Errorf("budget calls = %d, want 4", n)
	}
}

// A repo whose scan outlasts the day's calls goes on the next day and is
// that day's repo: it counts there, the next repo waits.
func TestRepoLimitUnfinishedCountsNextDay(t *testing.T) {
	e := newEnv(t, 2)
	e.scan.MaxReposPerDay = 1
	e.addRepo("PRJ", "a", goFiles(2))
	e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.dayOutcome("t1", day1); got != store.DayBudgetSpent {
		t.Errorf("day 1 outcome = %q, want %q", got, store.DayBudgetSpent)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning {
		t.Fatalf("a after day 1 = %+v, want running", s)
	}

	e.runDay(e.runner(), tm, day2)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted {
		t.Errorf("a after day 2 = %+v, want completed", s)
	}
	if n := e.budgetUsed("t1", day2); n != 1 {
		t.Errorf("day 2 budget calls = %d, want a's last chunk only", n)
	}
	if got := e.dayOutcome("t1", day2); got != store.DayRepoLimit {
		t.Errorf("day 2 outcome = %q, want %q", got, store.DayRepoLimit)
	}
	if got := e.scannedRepos("t1"); !equalRepos(got, "a") {
		t.Errorf("scans = %v, want b still waiting", got)
	}
}

// The count comes from the store: a restart within the day, after the day's
// repo completed but before the day finished, scans no second repo.
func TestRepoLimitAcrossRestart(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxReposPerDay = 1
	e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("PRJ"))

	ctx, cancel := context.WithCancel(waittest.Context(t))
	r := e.runner()
	r.d.Reporter = &cancelOnReport{fakeReporter: e.reporter, cancel: cancel}
	if err := r.RunDay(ctx, tm, day1); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunDay() = %v, want canceled", err)
	}
	if got := e.dayOutcome("t1", day1); got != "" {
		t.Fatalf("day finished as %q on shutdown", got)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted {
		t.Fatalf("a = %+v, want completed before the shutdown", s)
	}

	e.runDay(e.runner(), tm, day1)
	if got := e.dayOutcome("t1", day1); got != store.DayRepoLimit {
		t.Errorf("outcome after restart = %q, want %q", got, store.DayRepoLimit)
	}
	if got := e.scannedRepos("t1"); !equalRepos(got, "a") {
		t.Errorf("scans = %v, want a only: the restart counts it", got)
	}
}

// cancelOnReport is a Reporter that shuts the day down as a scan reports.
type cancelOnReport struct {
	*fakeReporter
	cancel func()
}

func (c *cancelOnReport) Report(ctx context.Context, _ *config.Team, scanID int64, _ report.Gate) (report.Result, error) {
	c.mu.Lock()
	c.reports[scanID]++
	c.mu.Unlock()
	c.cancel()
	return report.Result{}, ctx.Err()
}
