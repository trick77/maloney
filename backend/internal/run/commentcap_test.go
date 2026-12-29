package run

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// cappedScans runs day 1 with room for every repo, each scan's report
// opening a PR the comment cap left findings over; the scans, oldest first.
func cappedScans(e *env, tm *config.Team, repos ...string) []store.Scan {
	e.t.Helper()
	e.scan.MaxReposPerDay = len(repos)
	e.model.critical = true
	for _, name := range repos {
		e.addRepo("PRJ", name, goFiles(1))
		e.reporter.capped = append(e.reporter.capped, report.Result{Opened: true, Posted: 1, Left: 2})
	}
	e.runDay(e.runner(), tm, day1)
	scans := e.scans(tm.Slug)
	if len(scans) != len(repos) {
		e.t.Fatalf("day 1 scans = %d, want %d", len(scans), len(repos))
	}
	return scans
}

// sumOpened is the report PRs the fake opened, over every scan.
func sumOpened(e *env) int {
	n := 0
	for _, c := range e.reporter.openedPRs() {
		n += c
	}
	return n
}

// The day's repo limit bounds the PRs retries open: three capped reports
// whose full PRs were closed, a limit of one, and the day opens one
// remainder PR, holds the other two back and scans nothing new.
func TestRetryRepoLimit(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	scans := cappedScans(e, tm, "a", "b", "c")

	e.scan.MaxReposPerDay = 1
	for range scans {
		e.reporter.capped = append(e.reporter.capped, report.Result{Opened: true, Posted: 1, Left: 1})
	}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	for _, s := range scans {
		if got := e.reporter.counts()[s.ID]; got != 2 {
			t.Errorf("reports of %s = %d, want the retry", s.Repo, got)
		}
	}
	if got := sumOpened(e); got != 4 {
		t.Errorf("PRs opened = %d, want 3 on day 1 and 1 on day 2", got)
	}
	if n := strings.Count(logs.String(), "msg=report_retry_held"); n != 2 {
		t.Errorf("held retries logged = %d, want 2: %s", n, logs.String())
	}
	if got := len(e.scans("t1")); got != 3 {
		t.Errorf("scans = %d, want no new one", got)
	}
	if got := e.dayOutcome("t1", day2); got != store.DayRepoLimit {
		t.Errorf("day 2 outcome = %q, want %q", got, store.DayRepoLimit)
	}
}

// A remainder PR a retry opened counts after a restart within the day: the
// count is seeded from the report PRs opened since the day was claimed, so
// the next retry opens none.
func TestRetryRepoLimitAcrossRestart(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	scans := cappedScans(e, tm, "a", "b")

	e.scan.MaxReposPerDay = 1
	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	ctx, cancel := context.WithCancel(waittest.Context(t))
	r := e.runner()
	r.d.Reporter = &cancelOnOpen{fakeReporter: e.reporter, cancel: cancel}
	if err := r.RunDay(ctx, tm, day2); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunDay() = %v, want canceled", err)
	}
	if got := e.reporter.openedPRs()[scans[0].ID]; got != 2 {
		t.Fatalf("PRs of a = %d, want the remainder PR opened before the shutdown", got)
	}

	// a's PR is live: nothing to open; b's retry would open the next PR.
	e.reporter.capped = []report.Result{{Left: 1}, {Opened: true, Posted: 1, Left: 1}}
	e.runDay(e.runner(), tm, day2)
	if got := e.reporter.counts()[scans[1].ID]; got != 2 {
		t.Fatalf("reports of b = %d, want the retry", got)
	}
	if got := e.reporter.openedPRs()[scans[1].ID]; got != 1 {
		t.Errorf("PRs of b = %d, want none opened after the restart", got)
	}
	if got := e.dayOutcome("t1", day2); got != store.DayRepoLimit {
		t.Errorf("day 2 outcome = %q, want %q", got, store.DayRepoLimit)
	}
}

// The running scan holds one of the day's repos before the retries run: it
// is resumed after them and may open a PR. With a limit of one, a's retry
// opens no remainder PR beside b's running scan, which goes on.
func TestRetryCountsRunningScan(t *testing.T) {
	e := newEnv(t, 4)
	e.scan.MaxReposPerDay = 2
	e.model.critical = true
	e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(2))
	tm := team("t1", whole("PRJ"))
	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 2}}
	e.runDay(e.runner(), tm, day1)
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanCompleted || a.ReportedAt != nil {
		t.Fatalf("a after day 1 = %+v, want completed, its report capped", a)
	}
	if b := e.lastScan("t1", "PRJ", "b"); b.Status != store.ScanRunning {
		t.Fatalf("b after day 1 = %+v, want running", b)
	}
	e.closeLivePR("PRJ", "a")

	e.scan.MaxReposPerDay = 1
	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	if got := e.reporter.openedPRs()[a.ID]; got != 1 {
		t.Errorf("PRs of a = %d, want no remainder PR beside the running scan", got)
	}
	if got := logs.String(); !strings.Contains(got, "msg=report_retry_held") || !strings.Contains(got, "reason=repo_limit") {
		t.Errorf("logs = %s, want a's retry held at the repo limit", got)
	}
	if b := e.lastScan("t1", "PRJ", "b"); b.Status != store.ScanCompleted {
		t.Errorf("b after day 2 = %+v, want the running scan resumed and completed", b)
	}
}

// The report call that gives up the last finding left fails, as every
// comment of it failed, yet leaves nothing to retry: the scan is marked
// reported and not retried again.
func TestReportGivenUpSettles(t *testing.T) {
	e := newEnv(t, 20)
	e.model.critical = true
	e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.reporter.err, e.reporter.errRes = errors.New("comment refused"), report.Result{Failed: 1}
	e.runDay(e.runner(), tm, day1)
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanCompleted || a.ReportedAt != nil {
		t.Fatalf("a after day 1 = %+v, want completed, unreported", a)
	}
	fs, err := store.UnreportedCritical(t.Context(), e.db, "t1", "PRJ", "a", a.CommitID)
	if err != nil || len(fs) == 0 {
		t.Fatalf("findings to post = %v, %v", fs, err)
	}
	for _, f := range fs {
		for range store.MaxCommentFailures {
			if _, err := store.FailComment(t.Context(), e.db, f.ID); err != nil {
				t.Fatal(err)
			}
		}
	}

	e.runDay(e.runner(), tm, day2)
	if s, err := store.GetScan(t.Context(), e.db, a.ID); err != nil || s == nil || s.ReportedAt == nil {
		t.Errorf("a after day 2 = %+v, %v; want it marked reported", s, err)
	}
	e.runDay(e.runner(), tm, day3)
	if got := e.reporter.counts()[a.ID]; got != 2 {
		t.Errorf("reports of a = %d, want day 1 and the retry of day 2 only", got)
	}
}

// closeLivePR closes the repo's live report PR row as declined: the team
// closed the full PR.
func (e *env) closeLivePR(project, repo string) {
	e.t.Helper()
	e.closeLivePRAs(project, repo, store.PRDeclined)
}

// closeLivePRAs closes the repo's live report PR row in state.
func (e *env) closeLivePRAs(project, repo, state string) {
	e.t.Helper()
	p, err := store.LivePR(e.t.Context(), e.db, "t1", project, repo)
	if err != nil || p == nil {
		e.t.Fatalf("LivePR(%s/%s) = %v, %v", project, repo, p, err)
	}
	if err := store.SetPRState(e.t.Context(), e.db, p.ID, state, e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}
}

// Merging the full report PR lands its marker file on the default branch:
// a head that moved only by marker files is no move, and the retry opens the
// remainder PR the merged one promised; the scan stays unreported.
func TestRetryAfterMergedReportPR(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	old := cappedScans(e, tm, "a")[0]
	e.closeLivePRAs("PRJ", "a", store.PRMerged)
	repo := e.bb.repos[keyOf("PRJ", "a")]
	e.commit(repo, ".maloney/security-scan-2026-12-14-1.md", "# maloney security scan\n")

	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	if got := e.reporter.openedPRs()[old.ID]; got != 2 {
		t.Errorf("PRs of the scan = %d, want the remainder PR", got)
	}
	if e.bb.compareCalls() == 0 {
		t.Error("the head's changes were never read")
	}
	if s, err := store.GetScan(t.Context(), e.db, old.ID); err != nil || s == nil || s.ReportedAt != nil {
		t.Errorf("scan = %+v, %v; want it left unreported", s, err)
	}
	if got := logs.String(); strings.Contains(got, "report_retry_held") {
		t.Errorf("logs = %s, want the retry let through", got)
	}
}

// A marker file beside any other change is a move: the retry is held.
func TestRetryHeldMarkerAndCode(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	old := cappedScans(e, tm, "a")[0]
	e.closeLivePRAs("PRJ", "a", store.PRMerged)
	repo := e.bb.repos[keyOf("PRJ", "a")]
	e.commit(repo, ".maloney/security-scan-2026-12-14-1.md", "# maloney security scan\n")
	e.commit(repo, "src/.maloney/f02.go", vulnFile("f02"))

	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	if got := e.reporter.openedPRs()[old.ID]; got != 1 {
		t.Errorf("PRs of the old scan = %d, want no remainder PR", got)
	}
	if got := logs.String(); !strings.Contains(got, "reason=head_moved") {
		t.Errorf("logs = %s, want the retry held as head_moved", got)
	}
}

// The team notes lie beside the marker files but are none: a head that moved
// only by them holds the retry, whose PR would report verdicts given under the
// old notes and keep the rotation off the new head.
func TestRetryHeldNotesChanged(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	old := cappedScans(e, tm, "a")[0]
	e.closeLivePRAs("PRJ", "a", store.PRMerged)
	repo := e.bb.repos[keyOf("PRJ", "a")]
	e.commit(repo, scan.NotesPath, "Internal service.\n")

	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	if got := e.reporter.openedPRs()[old.ID]; got != 1 {
		t.Errorf("PRs of the old scan = %d, want no remainder PR", got)
	}
	if got := logs.String(); !strings.Contains(got, "reason=head_moved") {
		t.Errorf("logs = %s, want the retry held as head_moved", got)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.ID == old.ID || s.CommitID != repo.head {
		t.Errorf("last scan = %+v, want a new one at the new head", s)
	}
}

// Changes that cannot be read hold the retry back for today, as a head that
// cannot be read does.
func TestRetryHeldChangesUnreadable(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	old := cappedScans(e, tm, "a")[0]
	e.closeLivePRAs("PRJ", "a", store.PRMerged)
	repo := e.bb.repos[keyOf("PRJ", "a")]
	e.commit(repo, ".maloney/security-scan-2026-12-14-1.md", "# maloney security scan\n")
	e.bb.setFail(func(method, _, _ string) error {
		if method == "ChangedPaths" {
			return serverError("compare/changes")
		}
		return nil
	})

	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	if got := e.reporter.openedPRs()[old.ID]; got != 1 {
		t.Errorf("PRs of the scan = %d, want none opened", got)
	}
	if s, err := store.GetScan(t.Context(), e.db, old.ID); err != nil || s == nil || s.ReportedAt != nil {
		t.Errorf("scan = %+v, %v; want it left unreported", s, err)
	}
	if got := logs.String(); !strings.Contains(got, "level=WARN msg=report_retry_held") ||
		!strings.Contains(got, "reason=changes_unreadable") {
		t.Errorf("logs = %s, want the retry held as changes_unreadable", got)
	}
}

// The rest of a capped report is held once the default branch moved past its
// scan: no remainder PR (logged). The rotation scans the new head the same
// day, that scan's report posts the rest beside its own findings, and the old
// scan is retried no more.
func TestRetryHeldHeadMoved(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	old := cappedScans(e, tm, "a")[0]
	e.closeLivePR("PRJ", "a")
	repo := e.bb.repos[keyOf("PRJ", "a")]
	e.commit(repo, "f02.go", vulnFile("f02"))

	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	if got := e.reporter.openedPRs()[old.ID]; got != 1 {
		t.Errorf("PRs of the old scan = %d, want no remainder PR", got)
	}
	if got := logs.String(); !strings.Contains(got, "level=INFO msg=report_retry_held") ||
		!strings.Contains(got, "reason=head_moved") ||
		!strings.Contains(got, "old_head="+shortSHA(old.CommitID)) || !strings.Contains(got, "new_head="+shortSHA(repo.head)) {
		t.Errorf("logs = %s, want the retry held as head_moved with both heads", got)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.ID == old.ID || s.CommitID != repo.head || s.ReportedAt == nil {
		t.Errorf("last scan = %+v, want a new one at the new head, reported", s)
	}
	if ok, err := store.ReportSettled(t.Context(), e.db, "t1", "PRJ", "a", s.CommitID); err != nil || !ok {
		t.Errorf("settled = %v, %v; want the rest posted by the new scan's report", ok, err)
	}
	retries := e.reporter.counts()[old.ID]
	e.runDay(e.runner(), tm, day3)
	if got := e.reporter.counts()[old.ID]; got != retries {
		t.Errorf("reports of the old scan = %d, want no more than the %d before", got, retries)
	}
}

// A branch that moved past the scan and was reset to its commit before
// another scan completed is not scanned again: the held retry posts the rest.
func TestRetryAfterHeadReset(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	old := cappedScans(e, tm, "a")[0]
	e.closeLivePR("PRJ", "a")
	repo := e.bb.repos[keyOf("PRJ", "a")]
	e.commit(repo, "f02.go", vulnFile("f02"))
	e.bb.setNoHTTPClone(repo, true) // the new head cannot be scanned

	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	e.runDay(e.runner(), tm, day2)
	if got := e.reporter.openedPRs()[old.ID]; got != 1 {
		t.Fatalf("PRs of the scan = %d, want no remainder PR for the moved head", got)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.ID != old.ID || s.ReportedAt != nil {
		t.Fatalf("last scan = %+v, want the old one, unreported", s)
	}

	e.bb.mu.Lock()
	repo.head = old.CommitID
	e.bb.mu.Unlock()
	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	e.runDay(e.runner(), tm, day3)
	if got := e.reporter.openedPRs()[old.ID]; got != 2 {
		t.Errorf("PRs of the scan = %d, want the remainder PR", got)
	}
}

// A default branch gone from the forge holds the retry back too.
func TestRetryHeldBranchGone(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	old := cappedScans(e, tm, "a")[0]
	e.closeLivePR("PRJ", "a")
	e.bb.setFail(func(method, project, repo string) error {
		if method == "BranchHead" {
			return notFound(project + "/" + repo)
		}
		return nil
	})

	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	if got := e.reporter.openedPRs()[old.ID]; got != 1 {
		t.Errorf("PRs of the scan = %d, want none opened", got)
	}
	if got := logs.String(); !strings.Contains(got, "reason=head_gone") {
		t.Errorf("logs = %s, want the retry held as head_gone", got)
	}
}

// A head that cannot be read holds the retry back for today: no PR, the
// scan left unreported for the next day, logged.
func TestRetryHeldHeadUnreadable(t *testing.T) {
	e := newEnv(t, 20)
	tm := team("t1", whole("PRJ"))
	old := cappedScans(e, tm, "a")[0]
	e.closeLivePR("PRJ", "a")
	e.bb.setFail(func(method, _, _ string) error {
		if method == "BranchHead" {
			return serverError("branches")
		}
		return nil
	})

	e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 1}}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	if got := e.reporter.openedPRs()[old.ID]; got != 1 {
		t.Errorf("PRs of the scan = %d, want none opened", got)
	}
	if s, err := store.GetScan(t.Context(), e.db, old.ID); err != nil || s == nil || s.ReportedAt != nil {
		t.Errorf("scan = %+v, %v; want it left unreported", s, err)
	}
	if got := logs.String(); !strings.Contains(got, "msg=report_retry_held") || !strings.Contains(got, "reason=head_unreadable") {
		t.Errorf("logs = %s, want the retry held as head_unreadable", got)
	}
}

// cancelOnOpen is a Reporter that shuts the day down once a report opened a
// PR.
type cancelOnOpen struct {
	*fakeReporter
	cancel func()
}

func (c *cancelOnOpen) Report(ctx context.Context, tm *config.Team, scanID int64, mayOpen report.Gate) (report.Result, error) {
	res, err := c.fakeReporter.Report(ctx, tm, scanID, mayOpen)
	if res.Opened {
		c.cancel()
	}
	return res, err
}

// A report the comment cap stopped is no failure: logged at info as
// report_capped, not as report_incomplete. The next day's retry counts as
// one of the day's repos only when it opened a PR (the remainder PR): with a
// limit of one, that day starts no new repo; a retry that posted nothing, or
// failed, leaves the day's repo to a new scan. A retry with nothing done
// stays silent; one with a failed comment warns.
func TestCappedReportRetry(t *testing.T) {
	for _, c := range []struct {
		name      string
		retry     report.Result
		newRepo   bool
		logged    string
		notLogged []string
	}{
		{"retry opened the next PR", report.Result{Opened: true, Posted: 1, Left: 1}, false,
			"level=INFO msg=report_capped", []string{"report_incomplete"}},
		{"retry had nothing to do", report.Result{Left: 2}, true,
			"", []string{"report_capped", "report_incomplete"}},
		{"retry failed a comment", report.Result{Failed: 1, Left: 1}, true,
			"level=WARN msg=report_incomplete", []string{"report_capped"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, 10)
			e.scan.MaxReposPerDay = 1
			e.model.critical = true
			e.addRepo("PRJ", "a", goFiles(1))
			e.addRepo("PRJ", "b", goFiles(1))
			tm := team("t1", whole("PRJ"))
			e.reporter.capped = []report.Result{{Opened: true, Posted: 1, Left: 2}, c.retry}

			r := e.runner()
			var logs bytes.Buffer
			r.log = slog.New(slog.NewTextHandler(&logs, nil))
			e.runDay(r, tm, day1)
			a := e.lastScan("t1", "PRJ", "a")
			if a.Status != store.ScanCompleted || a.ReportedAt != nil {
				t.Fatalf("a = %+v, want completed and not reported: the cap left findings", a)
			}
			if got := logs.String(); !strings.Contains(got, "level=INFO msg=report_capped") ||
				!strings.Contains(got, "left=2") || strings.Contains(got, "report_incomplete") {
				t.Errorf("day 1 logs = %s, want report_capped at info with left=2, no report_incomplete", got)
			}

			r = e.runner()
			logs.Reset()
			r.log = slog.New(slog.NewTextHandler(&logs, nil))
			e.runDay(r, tm, day2)
			if got := e.reporter.counts()[a.ID]; got != 2 {
				t.Fatalf("reports of a = %d, want the retry", got)
			}
			want := []string{"a"}
			if c.newRepo {
				want = append(want, "b")
			}
			if got := e.scannedRepos("t1"); !equalRepos(got, want...) {
				t.Errorf("scans after day 2 = %v, want %v", got, want)
			}
			if got := e.dayOutcome("t1", day2); got != store.DayRepoLimit {
				t.Errorf("day 2 outcome = %q, want %q", got, store.DayRepoLimit)
			}
			// Only the retry's lines: b's own report went through.
			retry, _, _ := strings.Cut(logs.String(), "scan_started")
			if c.logged != "" && !strings.Contains(retry, c.logged) {
				t.Errorf("day 2 logs = %s, want %s", retry, c.logged)
			}
			for _, s := range c.notLogged {
				if strings.Contains(retry, s) {
					t.Errorf("day 2 logs = %s, want no %s", retry, s)
				}
			}
		})
	}
}
