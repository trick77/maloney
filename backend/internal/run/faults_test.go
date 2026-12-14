package run

import (
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/store"
)

// failList makes the listing of project fail with a 500.
func failList(project string) func(method, p, repo string) error {
	return func(method, p, _ string) error {
		if method == "ListProjectRepos" && strings.EqualFold(p, project) {
			return serverError(p)
		}
		return nil
	}
}

// failRepo makes method fail with a 500 for project/repo.
func failRepo(method, project, repo string) func(m, p, r string) error {
	return func(m, p, r string) error {
		if m == method && strings.EqualFold(p, project) && strings.EqualFold(r, repo) {
			return serverError(p + "/" + r)
		}
		return nil
	}
}

// Bitbucket failing on the running scan's repo ends the day as
// bitbucket_failed, the failure counted; the MaxFailures-th abandons the
// scan and the day goes on with the next repo, the abandoned one not
// counted against the repo limit.
func TestBitbucketErrorOnRunningScan(t *testing.T) {
	for _, method := range []string{"RepoInfo", "BranchHead"} {
		t.Run(method, func(t *testing.T) {
			e := newEnv(t, 2)
			e.scan.MaxReposPerDay = 1
			e.addRepo("OPS", "a", goFiles(2))
			e.addRepo("PRJ", "b", goFiles(1))
			e.addRepo("PRJ", "c", goFiles(1))
			tm := team("t1", whole("OPS"), whole("PRJ"))

			e.runDay(e.runner(), tm, day1)
			if s := e.lastScan("t1", "OPS", "a"); s.Status != store.ScanRunning {
				t.Fatalf("a after day 1 = %+v, want running", s)
			}
			e.bb.setFail(failRepo(method, "OPS", "a"))
			days := []string{day2, day3, "2026-12-17"}
			for i, day := range days[:MaxFailures-1] {
				e.runDay(e.runner(), tm, day)
				if got := e.dayOutcome("t1", day); got != store.DayBitbucketFailed {
					t.Errorf("%s outcome = %q, want %q", day, got, store.DayBitbucketFailed)
				}
				if s := e.lastScan("t1", "OPS", "a"); s.Status != store.ScanRunning || s.FailedAttempts != i+1 {
					t.Fatalf("a after %s = %+v, want running with %d failures", day, s, i+1)
				}
			}
			last := days[MaxFailures-1]
			e.scan.MaxCallsPerDay = 3 // b's two calls, one left over
			e.runDay(e.runner(), tm, last)
			a := e.lastScan("t1", "OPS", "a")
			if a.Status != store.ScanAbandoned || a.EndReason == nil || *a.EndReason != store.EndTooManyFailures {
				t.Errorf("a = %+v, want abandoned too_many_failures", a)
			}
			if b := e.lastScan("t1", "PRJ", "b"); b.Status != store.ScanCompleted {
				t.Errorf("b = %+v, want completed the day a was abandoned", b)
			}
			if got := e.dayOutcome("t1", last); got != store.DayRepoLimit {
				t.Errorf("%s outcome = %q, want %q", last, got, store.DayRepoLimit)
			}
			if got := e.scannedRepos("t1"); !equalRepos(got, "a", "b") {
				t.Errorf("scans = %v, want a and b, c past the limit", got)
			}
		})
	}
}

// One project that cannot be listed is left out for the day; the team's
// other project is scanned and the day does not fail.
func TestUnlistableProjectSkipped(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("OPS", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(1))
	e.bb.setFail(failList("OPS"))
	tm := team("t1", whole("OPS"), whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "b") {
		t.Errorf("scans = %v, want b only", got)
	}
	if got := e.dayOutcome("t1", day1); got != store.DayNothingToScan {
		t.Errorf("outcome = %q, want %q", got, store.DayNothingToScan)
	}
}

// No project of the team could be listed: the day fails.
func TestNoProjectListableFailsDay(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("OPS", "a", goFiles(1))
	e.bb.setFail(failList("OPS"))
	tm := team("t1", whole("OPS"))

	if err := e.runner().RunDay(waittest.Context(t), tm, day1); err == nil {
		t.Fatal("RunDay() = nil, want the listing error")
	}
	if got := e.dayOutcome("t1", day1); got != store.DayFailed {
		t.Errorf("outcome = %q, want %q", got, store.DayFailed)
	}
}

// A running scan in a project whose listing fails is not taken for gone: it
// goes on and completes.
func TestUnlistedProjectKeepsRunningScan(t *testing.T) {
	e := newEnv(t, 2)
	e.addRepo("OPS", "a", goFiles(2))
	e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("OPS"), whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	s := e.lastScan("t1", "OPS", "a")
	if s.Status != store.ScanRunning {
		t.Fatalf("a after day 1 = %+v, want running", s)
	}
	e.bb.setFail(failList("OPS"))
	e.runDay(e.runner(), tm, day2)
	got := e.lastScan("t1", "OPS", "a")
	if got.ID != s.ID || got.Status != store.ScanCompleted {
		t.Errorf("a after day 2 = %+v, want scan %d completed", got, s.ID)
	}
}
