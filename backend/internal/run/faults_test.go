package run

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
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

// The forge failing on the running scan's repo ends the day as
// forge_failed, the failure counted; the MaxFailures-th abandons the
// scan and the day goes on with the next repo, the abandoned one not
// counted against the repo limit.
func TestForgeErrorOnRunningScan(t *testing.T) {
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
				if got := e.dayOutcome("t1", day); got != store.DayForgeFailed {
					t.Errorf("%s outcome = %q, want %q", day, got, store.DayForgeFailed)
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

// The running scan's repo has no HTTP clone URL for a while and its clone is
// gone: each day ends as forge_failed with no failure counted, more days
// than MaxFailures, and the scan completes once the URL is back.
func TestNoCloneURLOnRunningScan(t *testing.T) {
	e := newEnv(t, 2)
	a := e.addRepo("OPS", "a", goFiles(3))
	tm := team("t1", whole("OPS"))
	e.runDay(e.runner(), tm, day1)
	s := e.lastScan("t1", "OPS", "a")
	if s.Status != store.ScanRunning {
		t.Fatalf("a after day 1 = %+v, want running", s)
	}
	if err := e.git.Remove(gitrepo.Repo{Team: "t1", Project: "OPS", Slug: "a"}); err != nil {
		t.Fatal(err)
	}
	e.bb.setNoHTTPClone(a, true)
	for _, day := range []string{day2, day3, "2026-12-17", "2026-12-18"} {
		e.runDay(e.runner(), tm, day)
		if got := e.dayOutcome("t1", day); got != store.DayForgeFailed {
			t.Errorf("%s outcome = %q, want %q", day, got, store.DayForgeFailed)
		}
		if got := e.lastScan("t1", "OPS", "a"); got.ID != s.ID || got.Status != store.ScanRunning || got.FailedAttempts != 0 {
			t.Fatalf("a after %s = %+v, want scan %d running, no failure counted", day, got, s.ID)
		}
	}
	e.bb.setNoHTTPClone(a, false)
	e.runDay(e.runner(), tm, "2026-12-19")
	if got := e.lastScan("t1", "OPS", "a"); got.ID != s.ID || got.Status != store.ScanCompleted {
		t.Errorf("a = %+v, want scan %d completed", got, s.ID)
	}
}

// A clone that still holds the scan's commit needs no fetch: the scan goes
// on without an HTTP clone URL.
func TestNoCloneURLCloneKept(t *testing.T) {
	e := newEnv(t, 2)
	a := e.addRepo("OPS", "a", goFiles(3))
	tm := team("t1", whole("OPS"))
	e.runDay(e.runner(), tm, day1)
	s := e.lastScan("t1", "OPS", "a")
	if s.Status != store.ScanRunning {
		t.Fatalf("a after day 1 = %+v, want running", s)
	}
	e.bb.setNoHTTPClone(a, true)
	e.runDay(e.runner(), tm, day2)
	if got := e.lastScan("t1", "OPS", "a"); got.ID != s.ID || got.Status != store.ScanCompleted {
		t.Errorf("a = %+v, want scan %d completed", got, s.ID)
	}
}

// The reader breaking while the profile's files are picked, as the
// MaxFailures-th failure in a row, abandons the scan and nothing more: the day
// goes on with the next repo.
func TestProfileReadAbandonsScan(t *testing.T) {
	e := newEnv(t, 10)
	content := goFiles(1)
	// Read for the profile alone: the plan and the chunks leave it out.
	content["README.md"] = "about a\n"
	a := e.addRepo("OPS", "a", content)
	e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("OPS"), whole("PRJ"))
	e.model.failProfiles = MaxFailures - 1
	for _, day := range []string{day1, day2} {
		e.runDay(e.runner(), tm, day)
	}
	if s := e.lastScan("t1", "OPS", "a"); s.Status != store.ScanRunning || s.FailedAttempts != MaxFailures-1 {
		t.Fatalf("a after day 2 = %+v, want running with %d failures", s, MaxFailures-1)
	}

	// The blob goes once the first chunk is cut, with the tree listed and open:
	// out of the pack for that, an object of its own.
	clone := filepath.Join(e.clones, "t1", "OPS", "a.git")
	packs, err := filepath.Glob(filepath.Join(clone, "objects", "pack", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packs {
		body, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if filepath.Ext(p) != ".pack" {
			continue
		}
		if _, err := gittest.Run(gittest.Bin(t), clone, body, nil, "unpack-objects", "-q"); err != nil {
			t.Fatal(err)
		}
	}
	oid := strings.TrimSpace(gittest.Git(t, a.remote.Work, "rev-parse", "HEAD:README.md"))
	blob := filepath.Join(clone, "objects", oid[:2], oid[2:])
	if _, err := os.Stat(blob); err != nil {
		t.Fatal(err)
	}
	r := e.runner()
	r.count = func(s string) int {
		if err := os.Remove(blob); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Error(err)
		}
		return lineCount(s)
	}
	e.runDay(r, tm, day3)
	s := e.lastScan("t1", "OPS", "a")
	if s.Status != store.ScanAbandoned || s.EndReason == nil || *s.EndReason != store.EndTooManyFailures || s.RepoProfile != nil {
		t.Errorf("a = %+v, want abandoned too_many_failures without a profile", s)
	}
	if b := e.lastScan("t1", "PRJ", "b"); b.Status != store.ScanCompleted {
		t.Errorf("b = %+v, want completed the day a was abandoned", b)
	}
	if got := e.dayOutcome("t1", day3); got != store.DayNothingToScan {
		t.Errorf("day 3 outcome = %q, want %q", got, store.DayNothingToScan)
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

// A failed listing is told with the repo list it is missing in, per team, until
// the next one that is made: the project listed again clears it, a day on which
// nothing could be listed leaves both as they were.
func TestUnlistedProjectIsTold(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("OPS", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("ops"), whole("PRJ"))
	r := e.runner()
	ops, prj := store.RepoRef{Project: "OPS", Repo: "a"}, store.RepoRef{Project: "PRJ", Repo: "b"}
	want := func(when string, repos []store.RepoRef, unlisted ...string) {
		t.Helper()
		if got := r.Repos("t1"); !slices.Equal(got, repos) {
			t.Errorf("%s: repos = %v, want %v", when, got, repos)
		}
		if got := r.Unlisted("t1"); !slices.Equal(got, unlisted) {
			t.Errorf("%s: unlisted = %v, want %v", when, got, unlisted)
		}
	}
	want("before a day", nil)
	e.bb.setFail(failList("OPS"))
	e.runDay(r, tm, day1)
	want("OPS failed", []store.RepoRef{prj}, "OPS")
	if got := r.Unlisted("t2"); len(got) != 0 {
		t.Errorf("another team's unlisted = %v", got)
	}
	r.Unlisted("t1")[0] = "changed"
	want("its slice changed", []store.RepoRef{prj}, "OPS")

	e.bb.setFail(func(method, _, _ string) error {
		if method == "ListProjectRepos" {
			return errors.New("down")
		}
		return nil
	})
	if err := r.RunDay(waittest.Context(t), tm, day2); err == nil {
		t.Fatal("RunDay() = nil, want the listing error")
	}
	want("all failed", []store.RepoRef{prj}, "OPS")

	e.bb.setFail(nil)
	e.runDay(r, tm, day3)
	want("listed again", []store.RepoRef{ops, prj})
}

// A project whose listing fails keeps the repos of its last one, day after day:
// what the team gave up before stays given up.
func TestUnlistedProjectKeepsItsLastListing(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("OPS", "a", goFiles(1))
	e.addRepo("OPS", "old", goFiles(1)).archived = true
	e.addRepo("PRJ", "b", goFiles(1))
	ops, prj, named := whole("ops"), whole("PRJ"), config.ProjectScope{Key: "OPS", Repos: []string{"a"}}
	a, b := store.RepoRef{Project: "OPS", Repo: "a"}, store.RepoRef{Project: "PRJ", Repo: "b"}
	r := e.runner()
	want := func(when string, unlisted []string, repos ...store.RepoRef) {
		t.Helper()
		if got := r.Repos("t1"); !slices.Equal(got, repos) {
			t.Errorf("%s: repos = %v, want %v", when, got, repos)
		}
		if got := r.Unlisted("t1"); !slices.Equal(got, unlisted) {
			t.Errorf("%s: unlisted = %v, want %v", when, got, unlisted)
		}
	}
	e.runDay(r, team("t1", ops, prj), day1)
	want("listed", nil, a, b)
	e.bb.setFail(failList("OPS"))
	for _, day := range []string{day2, day3} {
		e.runDay(r, team("t1", ops, prj), day)
		want(day+", OPS failed", nil, b, a)
	}

	// Held by name before, the whole project was never listed.
	r = e.runner()
	e.runDay(r, team("t1", named, prj), "2027-01-10")
	want("held by name", nil, a, b)
	e.runDay(r, team("t1", ops, prj), "2027-01-11")
	want("then whole, OPS failed", []string{"OPS"}, b)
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
