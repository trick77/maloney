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
