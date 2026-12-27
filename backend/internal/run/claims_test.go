package run

import (
	"context"
	"testing"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

func (e *env) claim(teamSlug string, scopes ...config.ProjectScope) {
	e.t.Helper()
	if _, err := store.NewClaims(e.db).AddClaims(e.t.Context(), teamSlug, server, scopes, "team:"+teamSlug); err != nil {
		e.t.Fatal(err)
	}
}

// unclaim removes the claims, and with purge the team's scan rows on them,
// as POST /onboard remove does.
func (e *env) unclaim(ctx context.Context, teamSlug string, purge bool, scopes ...config.ProjectScope) {
	e.t.Helper()
	c := store.NewClaims(e.db)
	if _, err := c.RemoveClaims(ctx, teamSlug, scopes); err != nil {
		e.t.Error(err)
	}
	if !purge {
		return
	}
	for _, s := range scopes {
		if _, err := c.PurgeScans(ctx, teamSlug, s.Key, ""); err != nil {
			e.t.Error(err)
		}
	}
}

// The claim is removed while its repo is scanned, the scan's rows purged:
// the scan ends cleanly, its clone is removed, the paid call stays in the
// ledger, and the day goes on with the team's other repos.
func TestClaimRemovedMidScan(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("OPS", "a", goFiles(3))
	e.addRepo("PRJ", "b", goFiles(1))
	e.claim("t1", whole("OPS"))
	tm := team("t1", whole("PRJ"))
	e.model.onScan = func(n int) {
		if n == 1 {
			e.unclaim(t.Context(), "t1", true, whole("OPS"))
		}
	}

	e.runDay(e.runner(), tm, day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "b") {
		t.Errorf("scans = %v, want b only: a's rows are purged", got)
	}
	if s := e.lastScan("t1", "PRJ", "b"); s.Status != store.ScanCompleted {
		t.Errorf("b = %+v, want completed", s)
	}
	if got := e.dayOutcome("t1", day1); got != store.DayNothingToScan {
		t.Errorf("outcome = %q, want %q", got, store.DayNothingToScan)
	}
	if e.hasClone("t1", "OPS", "a") {
		t.Error("a's clone is still on disk")
	}
	// a's profile and its cut chunk, b's profile and chunk.
	if n := e.budgetUsed("t1", day1); n != 4 {
		t.Errorf("budget calls = %d, want 4", n)
	}
}

// callRows are the team's calls rows of kind.
func (e *env) callRows(teamSlug, kind string) int {
	e.t.Helper()
	var n int
	if err := e.db.QueryRowContext(e.t.Context(), `SELECT count(*) FROM calls WHERE team_slug = ? AND kind = ?`,
		teamSlug, kind).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// The scan's rows are purged while a model call is out: whatever path the
// call's row takes (a failed call, the profile, a judge run), the paid call
// stays in the ledger and the scan ends cleanly.
func TestPurgedMidCallKeepsLedger(t *testing.T) {
	t.Run("failed scan call", func(t *testing.T) {
		e := newEnv(t, 10)
		e.addRepo("OPS", "a", goFiles(2))
		e.claim("t1", whole("OPS"))
		e.model.failScans = 1
		e.model.onScan = func(n int) {
			if n == 1 {
				e.unclaim(t.Context(), "t1", true, whole("OPS"))
			}
		}
		e.runDay(e.runner(), team("t1"), day1)
		if got := e.callRows("t1", store.CallScan); got != 1 {
			t.Errorf("scan call rows = %d, want the failed call", got)
		}
	})
	t.Run("profile", func(t *testing.T) {
		e := newEnv(t, 10)
		e.addRepo("OPS", "a", goFiles(2))
		e.claim("t1", whole("OPS"))
		e.model.onProfile = func() { e.unclaim(t.Context(), "t1", true, whole("OPS")) }
		e.runDay(e.runner(), team("t1"), day1)
		if got := e.callRows("t1", store.CallProfile); got != 1 {
			t.Errorf("profile call rows = %d, want the profile call", got)
		}
		if e.hasClone("t1", "OPS", "a") {
			t.Error("purged scan's clone is still on disk")
		}
	})
	t.Run("judge", func(t *testing.T) {
		e := newEnv(t, 10)
		e.addRepo("OPS", "a", goFiles(1))
		e.claim("t1", whole("OPS"))
		r := e.runner()
		r.judge = func(ctx context.Context, deps scan.JudgeDeps, req scan.JudgeRequest) scan.JudgeRun {
			e.unclaim(ctx, "t1", true, whole("OPS"))
			return scan.Judge(ctx, deps, req)
		}
		e.runDay(r, team("t1"), day1)
		asked := e.model.calls(scan.JudgeSchemaName)
		if asked == 0 {
			t.Fatal("no judge call was made")
		}
		if got := e.callRows("t1", store.CallJudge); got != asked {
			t.Errorf("judge call rows = %d, want %d", got, asked)
		}
	})
}

// A scan left running overnight is purged with its claim: nothing ends it in
// the runner, and the next day's start removes its clone.
func TestPurgedScanCloneSwept(t *testing.T) {
	e := newEnv(t, 2)
	e.addRepo("OPS", "ansible", goFiles(3))
	e.claim("t1", whole("OPS"))
	tm := team("t1")

	e.runDay(e.runner(), tm, day1)
	if s := e.lastScan("t1", "OPS", "ansible"); s.Status != store.ScanRunning {
		t.Fatalf("scan after day 1 = %+v, want running", s)
	}
	e.unclaim(t.Context(), "t1", true, whole("OPS"))
	if !e.hasClone("t1", "OPS", "ansible") {
		t.Fatal("clone gone before the next day")
	}

	e.runDay(e.runner(), tm, day2)
	if e.hasClone("t1", "OPS", "ansible") {
		t.Error("purged scan's clone is still on disk")
	}
}

// The day's start removes every clone of the team but the running scan's;
// another team's clones stay.
func TestCloneSweepKeepsRunningScan(t *testing.T) {
	e := newEnv(t, 2)
	e.addRepo("OPS", "a", goFiles(3))
	orphan := e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("OPS"))

	e.runDay(e.runner(), tm, day1)
	if s := e.lastScan("t1", "OPS", "a"); s.Status != store.ScanRunning {
		t.Fatalf("a after day 1 = %+v, want running", s)
	}
	for _, r := range []gitrepo.Repo{{Team: "t1", Project: "PRJ", Slug: "b"}, {Team: "t2", Project: "PRJ", Slug: "b"}} {
		if _, _, err := e.git.Fetch(t.Context(), r, orphan.remote.URL, "Bearer bot-token", "main"); err != nil {
			t.Fatal(err)
		}
	}
	// Bitbucket fails on a: the day ends before a's work, which would remove
	// its clone on completion.
	e.bb.setFail(failRepo("RepoInfo", "OPS", "a"))

	e.runDay(e.runner(), tm, day2)
	if got := e.dayOutcome("t1", day2); got != store.DayForgeFailed {
		t.Fatalf("day 2 outcome = %q, want %q", got, store.DayForgeFailed)
	}
	if !e.hasClone("t1", "OPS", "a") {
		t.Error("running scan's clone was swept")
	}
	if e.hasClone("t1", "PRJ", "b") {
		t.Error("clone without a running scan is still on disk")
	}
	if !e.hasClone("t2", "PRJ", "b") {
		t.Error("another team's clone was swept")
	}
}

// A repo unclaimed after the day listed it is not started later that day;
// the repo it was listed beside is.
func TestUnclaimedRepoNotStarted(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("AAA", "x", goFiles(1))
	e.addRepo("OPS", "a", goFiles(1))
	e.claim("t1", config.ProjectScope{Key: "OPS", Repos: []string{"a"}})
	tm := team("t1", whole("AAA"))
	e.model.onScan = func(n int) {
		if n == 1 {
			e.unclaim(t.Context(), "t1", false, config.ProjectScope{Key: "OPS", Repos: []string{"a"}})
		}
	}

	e.runDay(e.runner(), tm, day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "x") {
		t.Errorf("scans = %v, want x only", got)
	}
}

// A claim made on another Bitbucket server does not follow the team to its
// current one: the project of the same key here is not scanned.
func TestClaimOnAnotherServerNotScanned(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("AAA", "x", goFiles(1))
	e.addRepo("OPS", "a", goFiles(1))
	if _, err := store.NewClaims(e.db).AddClaims(t.Context(), "t1", "https://bb-old.example.com",
		[]config.ProjectScope{whole("OPS")}, "team:t1"); err != nil {
		t.Fatal(err)
	}

	e.runDay(e.runner(), team("t1", whole("AAA")), day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "x") {
		t.Errorf("scans = %v, want x only", got)
	}
}

// A running scan whose claim went between the listing and its resume is
// ended as gone, its clone removed.
func TestUnclaimedBeforeResume(t *testing.T) {
	e := newEnv(t, 4)
	e.addRepo("AAA", "x", goFiles(1))
	e.addRepo("OPS", "a", goFiles(2))
	e.claim("t1", whole("OPS"))
	tm := team("t1", whole("AAA"))
	e.reporter.err = context.DeadlineExceeded // x stays unreported: retried first on day 2

	e.runDay(e.runner(), tm, day1)
	if s := e.lastScan("t1", "OPS", "a"); s.Status != store.ScanRunning {
		t.Fatalf("a after day 1 = %+v, want running", s)
	}
	r := e.runner()
	r.d.Reporter = &unclaimOnReport{fakeReporter: e.reporter, do: func(ctx context.Context) {
		e.unclaim(ctx, "t1", false, whole("OPS"))
	}}
	e.runDay(r, tm, day2)
	a := e.lastScan("t1", "OPS", "a")
	if a.Status != store.ScanAbandoned || a.EndReason == nil || *a.EndReason != store.EndRepoGone {
		t.Errorf("a = %+v, want abandoned repo_gone", a)
	}
	if e.hasClone("t1", "OPS", "a") {
		t.Error("a's clone is still on disk")
	}
}

// unclaimOnReport runs do on its first report, then reports as the fake.
type unclaimOnReport struct {
	*fakeReporter
	do   func(ctx context.Context)
	done bool
}

func (u *unclaimOnReport) Report(ctx context.Context, tm *config.Team, scanID int64, mayOpen report.Gate) (report.Result, error) {
	if !u.done {
		u.done = true
		u.do(ctx)
	}
	return u.fakeReporter.Report(ctx, tm, scanID, mayOpen)
}

// A repo of a whole project the team holds is held unless excluded; one
// named explicitly is held even so; another project's is not.
func TestStillHeld(t *testing.T) {
	e := newEnv(t, 10)
	tm := team("t1", whole("PRJ"))
	e.claim("t1", config.ProjectScope{Key: "PRJ", Repos: []string{"App-Infra"}}, config.ProjectScope{Key: "OPS", Repos: []string{"a"}})
	w := &dayWork{r: e.runner(), team: tm}
	for _, c := range []struct {
		project, repo string
		want          bool
	}{
		{"prj", "app", true},
		{"PRJ", "app-infra", true},
		{"PRJ", "tools-infra", false},
		{"OPS", "a", true},
		{"OPS", "b", false},
		{"XYZ", "a", false},
	} {
		got, err := w.stillHeld(t.Context(), c.project, c.repo)
		if err != nil || got != c.want {
			t.Errorf("stillHeld(%s/%s) = %v, %v; want %v", c.project, c.repo, got, err, c.want)
		}
	}
}
