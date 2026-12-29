package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/waittest"
	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// A budget of 3: repo a takes the profile and its one chunk and completes,
// repo b gets its profile. The next day b resumes without a new profile and
// completes; a, unchanged, is skipped.
func TestDayTwoReposBudgetThree(t *testing.T) {
	e := newEnv(t, 3)
	e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(2))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.dayOutcome("t1", day1); got != store.DayBudgetSpent {
		t.Errorf("day 1 outcome = %q, want %q", got, store.DayBudgetSpent)
	}
	if n := e.budgetUsed("t1", day1); n != 3 {
		t.Errorf("day 1 budget calls = %d, want 3", n)
	}
	a, b := e.lastScan("t1", "PRJ", "a"), e.lastScan("t1", "PRJ", "b")
	if a.Status != store.ScanCompleted || a.FilesScanned != 1 {
		t.Errorf("a = %+v, want completed", a)
	}
	if b.Status != store.ScanRunning || b.RepoProfile == nil || b.NextIndex != 0 {
		t.Errorf("b = %+v, want running with its profile, cursor 0", b)
	}
	if e.hasClone("t1", "PRJ", "a") {
		t.Error("a's clone is still on disk after it completed")
	}
	if got := e.reporter.counts(); got[a.ID] != 1 || len(got) != 1 {
		t.Errorf("reports = %v, want one for scan %d", got, a.ID)
	}
	if rows, err := store.ScanFindings(t.Context(), e.db, a.ID, store.FindingUnjudged); err != nil || len(rows) != 0 {
		t.Errorf("a's unjudged findings = %d, %v; want all judged", len(rows), err)
	}

	e.runDay(e.runner(), tm, day2)
	if got := e.dayOutcome("t1", day2); got != store.DayNothingToScan {
		t.Errorf("day 2 outcome = %q, want %q", got, store.DayNothingToScan)
	}
	b = e.lastScan("t1", "PRJ", "b")
	if b.Status != store.ScanCompleted || b.FilesScanned != 2 {
		t.Errorf("b on day 2 = %+v, want completed", b)
	}
	if n := e.budgetUsed("t1", day2); n != 2 {
		t.Errorf("day 2 budget calls = %d, want b's two chunks", n)
	}
	if n := e.model.calls(scan.ProfileSchemaName); n != 2 {
		t.Errorf("profile calls = %d, want one per scan", n)
	}
	if got := e.reporter.counts(); got[b.ID] != 1 || len(got) != 2 {
		t.Errorf("reports = %v, want one each", got)
	}
	if n := len(e.scans("t1")); n != 2 {
		t.Errorf("scans = %d, want 2: unchanged a not scanned again", n)
	}
}

// A shutdown during a scan call leaves the day open; the next start resumes
// the day and the scan at its cursor, without a second profile.
func TestRestartMidDay(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(3))
	tm := team("t1", whole("PRJ"))

	ctx, cancel := context.WithCancel(waittest.Context(t))
	e.model.onScan = func(n int) {
		if n == 2 {
			cancel()
		}
	}
	if err := e.runner().RunDay(ctx, tm, day1); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunDay() = %v, want canceled", err)
	}
	if got := e.dayOutcome("t1", day1); got != "" {
		t.Fatalf("day finished as %q on shutdown", got)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanRunning || s.NextIndex != 1 || s.FailedAttempts != 0 {
		t.Fatalf("scan after shutdown = %+v, want running at index 1, no failure", s)
	}

	e.model.onScan = nil
	e.runDay(e.runner(), tm, day1)
	s = e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted || s.FilesScanned != 3 {
		t.Errorf("scan = %+v, want completed", s)
	}
	if n := e.model.calls(scan.ProfileSchemaName); n != 1 {
		t.Errorf("profile calls = %d, want 1", n)
	}
	// profile, chunk 1, the cut chunk 2 (in the ledger), chunk 2, chunk 3.
	if n := e.budgetUsed("t1", day1); n != 5 {
		t.Errorf("budget calls = %d, want 5", n)
	}
	if got := e.dayOutcome("t1", day1); got != store.DayNothingToScan {
		t.Errorf("outcome = %q", got)
	}
}

// The branch moved under a running scan: the scan goes on at the commit it
// started on, without a fetch or a second profile, and completes; the next
// scan takes the new head.
func TestHeadMovedScanFinishes(t *testing.T) {
	e := newEnv(t, 2)
	r := e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	old := e.lastScan("t1", "PRJ", "a")
	if old.Status != store.ScanRunning || old.NextIndex != 1 {
		t.Fatalf("day 1 scan = %+v", old)
	}
	for _, name := range []string{"f03", "f04", "f05"} {
		e.commit(r, name+".go", vulnFile(name))
	}

	e.runDay(e.runner(), tm, day2)
	scans := e.scans("t1")
	if len(scans) != 1 {
		t.Fatalf("scans = %+v, want the one scan only", scans)
	}
	if s := scans[0]; s.Status != store.ScanCompleted || s.CommitID != old.CommitID || s.FilesScanned != 2 {
		t.Errorf("scan = %+v, want completed at %s over its 2 files", s, old.CommitID)
	}
	if n := e.model.calls(scan.ProfileSchemaName); n != 1 {
		t.Errorf("profile calls = %d, want 1", n)
	}
	if got := e.reporter.counts(); got[old.ID] != 1 {
		t.Errorf("reports = %v, want the scan reported", got)
	}

	e.runDay(e.runner(), tm, day3)
	scans = e.scans("t1")
	if len(scans) != 2 {
		t.Fatalf("scans = %+v, want a new one at the new head", scans)
	}
	if n := scans[1]; n.Status != store.ScanRunning || n.CommitID != r.head || n.FilesTotal != 3 || n.FilesUnchanged != 2 {
		t.Errorf("new scan = %+v, want running at %s over the 3 new files", n, r.head)
	}
}

// The clone lost the running scan's commit and the branch moved on: the
// scan cannot go on and is replaced by one at the new head. That one reads
// the file the old scan had read too: only a scan that completes says whether
// its finding is still there.
func TestCloneGoneHeadMoved(t *testing.T) {
	e := newEnv(t, 2)
	r := e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if err := e.git.Remove(gitrepo.Repo{Team: "t1", Project: "PRJ", Slug: "a"}); err != nil {
		t.Fatal(err)
	}
	e.commit(r, "f03.go", vulnFile("f03"))

	e.runDay(e.runner(), tm, day2)
	scans := e.scans("t1")
	if len(scans) != 2 {
		t.Fatalf("scans = %+v, want the old and its replacement", scans)
	}
	if o := scans[0]; o.Status != store.ScanAbandoned || o.EndReason == nil || *o.EndReason != store.EndHeadMoved {
		t.Errorf("old scan = %+v, want abandoned head_moved", o)
	}
	if n := scans[1]; n.Status != store.ScanRunning || n.CommitID != r.head || n.FilesTotal != 3 || n.NextIndex != 1 {
		t.Errorf("new scan = %+v, want running at %s over 3 files", n, r.head)
	}
	// The second fetch was the old scan's, though it led to the new one.
	fetches := e.fetches("t1", "PRJ", "a")
	if len(fetches) != 2 {
		t.Fatalf("fetches = %+v, want one per day", fetches)
	}
	for _, f := range fetches {
		e.wantFetch(f, store.FetchOK, scans[0].ID)
	}
}

// Forge requests carry the scan they are made for: none while a repo is
// looked at for a new one, the running scan's on a resume.
func TestForgeCallsCarryTheScan(t *testing.T) {
	e := newEnv(t, 2)
	e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	s := e.lastScan("t1", "PRJ", "a")
	if got := e.bb.branchHeadScans(); s.Status != store.ScanRunning || !slices.Equal(got, []int64{0}) {
		t.Fatalf("day 1: scan %+v, asked under %v; want running, one call under no scan", s, got)
	}

	e.runDay(e.runner(), tm, day2)
	if got := e.bb.branchHeadScans(); len(got) < 2 || got[1] != s.ID {
		t.Errorf("asked under %v, want the resume's under scan %d", got, s.ID)
	}
}

// One fetches row per fetch: the scan's for one it led to, no scan for one
// that failed, no row for a branch that is not there.
func TestFetchRecorded(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "ok", goFiles(1))
	// Bitbucket still names the branch; the remote no longer has it.
	gone := e.addRepo("PRJ", "gone", goFiles(1))
	gittest.Git(t, gone.remote.Bare, "update-ref", "-d", "refs/heads/main")
	down := e.addRepo("PRJ", "down", goFiles(1))
	down.remote.URL += "-nowhere"
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)

	if got := e.fetches("t1", "PRJ", "ok"); len(got) != 1 {
		t.Errorf("ok's fetches = %+v, want one", got)
	} else {
		e.wantFetch(got[0], store.FetchOK, e.lastScan("t1", "PRJ", "ok").ID)
	}
	if got := e.fetches("t1", "PRJ", "down"); len(got) != 1 {
		t.Errorf("down's fetches = %+v, want one", got)
	} else {
		e.wantFetch(got[0], store.FetchFailed, 0)
	}
	if got := e.fetches("t1", "PRJ", "gone"); len(got) != 0 {
		t.Errorf("gone's fetches = %+v, want none", got)
	}
}

// A shutdown in the middle of a fetch leaves no row: nothing failed.
func TestFetchCutByShutdown(t *testing.T) {
	e := newEnv(t, 10)
	rem := gittest.Serve(t, gittest.Options{Token: "bot-token", Hold: true})
	rem.Stage("a.go", []byte("package a\n"))
	e.bb.add(&fakeRepo{project: "PRJ", slug: "a", remote: rem, head: rem.Commit()})
	r, tm := e.runner(), team("t1", whole("PRJ"))
	ctx, cancel := context.WithCancel(waittest.Context(t))
	defer cancel()

	ended := make(chan error, 1)
	go func() { ended <- r.RunDay(ctx, tm, day1) }()
	waittest.Recv(t, "fetch request at the server", rem.Arrived)
	cancel()

	if err := waittest.Recv(t, "the day's end", ended); !errors.Is(err, context.Canceled) {
		t.Errorf("RunDay = %v, want context.Canceled", err)
	}
	if got := e.fetches("t1", "PRJ", "a"); len(got) != 0 {
		t.Errorf("fetches = %+v, want none", got)
	}
}

// A running scan whose file order hashes differently at the same commit
// restarts from index 0; the findings found again repeat the stored ones.
func TestOrderHashChanged(t *testing.T) {
	e := newEnv(t, 2)
	e.addRepo("PRJ", "a", goFiles(3))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	s := e.lastScan("t1", "PRJ", "a")
	if s.NextIndex != 1 {
		t.Fatalf("day 1 scan = %+v", s)
	}
	first := e.model.scannedFiles()[0][0]
	if _, err := e.db.ExecContext(t.Context(), `UPDATE scans SET order_hash = 'stale' WHERE id = ?`, s.ID); err != nil {
		t.Fatal(err)
	}

	e.runDay(e.runner(), tm, day2)
	s = e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanRunning || s.OrderHash == "stale" || s.NextIndex != 2 || s.FilesScanned != 2 {
		t.Errorf("scan = %+v, want reset to 0 and two chunks on", s)
	}
	scanned := e.model.scannedFiles()
	if len(scanned) != 3 || scanned[1][0] != first {
		t.Errorf("scanned = %v, want %s again first on day 2", scanned, first)
	}
	rows, err := store.FileFindings(t.Context(), e.db, "t1", "PRJ", "a", first)
	if err != nil {
		t.Fatal(err)
	}
	var statuses []string
	for _, r := range rows {
		statuses = append(statuses, r.Status)
	}
	if !slices.Equal(statuses, []string{store.FindingNotCritical, store.FindingRepeat}) {
		t.Errorf("findings of %s = %v, want the judged one and its repeat", first, statuses)
	}
}

// A repo over the clone limit gets a too_large row; the next repo is
// scanned the same day, and the large one is not fetched again while its
// head stays.
func TestTooLarge(t *testing.T) {
	e := newEnv(t, 10)
	e.git = gitrepo.New(gittest.Bin(t), e.clones, 64<<10)
	big := goFiles(1)
	noise := make([]byte, 256<<10)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range noise {
		noise[i] = byte(rng.Uint32())
	}
	big["blob.bin"] = string(noise)
	e.addRepo("PRJ", "big", big)
	e.addRepo("PRJ", "small", goFiles(1))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if s := e.lastScan("t1", "PRJ", "big"); s.Status != store.ScanTooLarge || s.EndReason == nil || *s.EndReason != store.EndTooLarge {
		t.Errorf("big = %+v, want too_large", s)
	}
	if s := e.lastScan("t1", "PRJ", "small"); s.Status != store.ScanCompleted {
		t.Errorf("small = %+v, want completed", s)
	}
	e.runDay(e.runner(), tm, day2)
	if n := len(e.scans("t1")); n != 2 {
		t.Errorf("scans after day 2 = %d, want no new row", n)
	}
	if got := e.fetches("t1", "PRJ", "big"); len(got) != 1 {
		t.Errorf("big's fetches = %+v, want one", got)
	} else {
		e.wantFetch(got[0], store.FetchTooLarge, e.lastScan("t1", "PRJ", "big").ID)
	}
}

// A completed repo whose head did not move costs nothing the next day.
func TestUnchangedHeadSkipped(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	calls := len(e.model.kinds)

	e.runDay(e.runner(), tm, day2)
	if n := len(e.model.kinds); n != calls {
		t.Errorf("model calls on day 2 = %d, want none", n-calls)
	}
	if got := e.dayOutcome("t1", day2); got != store.DayNothingToScan {
		t.Errorf("outcome = %q", got)
	}
}

// A repo with a live report PR gets no new scan.
func TestLivePRSkipped(t *testing.T) {
	e := newEnv(t, 10)
	r := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	if _, err := store.InsertPR(t.Context(), e.db, store.NewPR{TeamSlug: "t1", Project: "PRJ", Repo: "a",
		Branch: "maloney/security-scan-" + day1, CommitID: r.head}, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.commit(r, "f02.go", vulnFile("f02"))
	e.runDay(e.runner(), tm, day2)
	if n := len(e.scans("t1")); n != 1 {
		t.Errorf("scans = %d, want no new scan while the PR is live", n)
	}
	if n := e.reporter.settleCalls(); n != 1 {
		t.Errorf("settle calls = %d, want the live PR checked once", n)
	}
}

// A live PR row whose PR Bitbucket has declined (the close event was missed)
// is closed before the repo is passed over: the repo is scanned again.
func TestStaleLivePRSettled(t *testing.T) {
	e := newEnv(t, 10)
	r := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	if _, err := store.InsertPR(t.Context(), e.db, store.NewPR{TeamSlug: "t1", Project: "PRJ", Repo: "a",
		Branch: "maloney/security-scan-" + day1, CommitID: r.head}, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.reporter.prClosed = func(string, string) (string, error) { return store.PRDeclined, nil }
	e.commit(r, "f02.go", vulnFile("f02"))

	e.runDay(e.runner(), tm, day2)
	if s := e.lastScan("t1", "PRJ", "a"); len(e.scans("t1")) != 2 || s.Status != store.ScanCompleted || s.CommitID != r.head {
		t.Errorf("scans = %+v, want a second scan at the new head", e.scans("t1"))
	}
	if p, err := store.LivePR(t.Context(), e.db, "t1", "PRJ", "a"); err != nil || p != nil {
		t.Errorf("live PR = %+v, %v; want the row closed", p, err)
	}
}

// Bitbucket failing on the check keeps the repo skipped for the day, and the
// day does not fail.
func TestLivePRSettleErrorSkips(t *testing.T) {
	e := newEnv(t, 10)
	r := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	if _, err := store.InsertPR(t.Context(), e.db, store.NewPR{TeamSlug: "t1", Project: "PRJ", Repo: "a",
		Branch: "maloney/security-scan-" + day1, CommitID: r.head}, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.reporter.prClosed = func(string, string) (string, error) { return "", serverError("pull-requests") }
	e.commit(r, "f02.go", vulnFile("f02"))

	e.runDay(e.runner(), tm, day2)
	if n := e.reporter.settleCalls(); n != 1 {
		t.Fatalf("settle calls = %d, want the check made", n)
	}
	if n := len(e.scans("t1")); n != 1 {
		t.Errorf("scans = %d, want no new scan", n)
	}
	if got := e.dayOutcome("t1", day2); got != store.DayNothingToScan {
		t.Errorf("outcome = %q, want %q", got, store.DayNothingToScan)
	}
}

// declinedPR stores a report PR row of PRJ/a, opened in Bitbucket and then
// declined.
func (e *env) declinedPR(head string) int64 {
	e.t.Helper()
	id, err := store.InsertPR(e.t.Context(), e.db, store.NewPR{TeamSlug: "t1", Project: "PRJ", Repo: "a",
		Branch: "maloney/security-scan-" + day1, CommitID: head}, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	if err := store.SetPROpened(e.t.Context(), e.db, id, 7, time.Now()); err != nil {
		e.t.Fatal(err)
	}
	if err := store.SetPRState(e.t.Context(), e.db, id, store.PRDeclined, time.Now()); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// A declined report PR is asked about before its repo is scanned again:
// reopened in Bitbucket, its row is open again and the repo skipped; still
// declined, or the check failing (logged), the repo is scanned.
func TestDeclinedPRReopened(t *testing.T) {
	for _, c := range []struct {
		name     string
		state    func(string, string) (string, error)
		reopened bool
		logged   string
	}{
		{"reopened", func(string, string) (string, error) { return "OPEN", nil }, true, ""},
		{"still declined", func(string, string) (string, error) { return "DECLINED", nil }, false, ""},
		{"check failed", func(string, string) (string, error) { return "", serverError("pull-requests") },
			false, "report_pr_reopen_unchecked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, 10)
			r := e.addRepo("PRJ", "a", goFiles(1))
			tm := team("t1", whole("PRJ"))
			e.runDay(e.runner(), tm, day1)
			row := e.declinedPR(r.head)
			e.reporter.prState = c.state
			e.commit(r, "f02.go", vulnFile("f02"))

			run := e.runner()
			var logs bytes.Buffer
			run.log = slog.New(slog.NewTextHandler(&logs, nil))
			e.runDay(run, tm, day2)
			if n := e.reporter.reopenCalls(); n != 1 {
				t.Fatalf("reopen checks = %d, want 1", n)
			}
			live, err := store.LivePR(t.Context(), e.db, "t1", "PRJ", "a")
			if err != nil {
				t.Fatal(err)
			}
			scans := len(e.scans("t1"))
			if c.reopened {
				if live == nil || live.ID != row || scans != 1 {
					t.Errorf("live = %+v, scans = %d; want row %d open, no new scan", live, scans, row)
				}
				if !strings.Contains(logs.String(), "reason=live_pr") {
					t.Errorf("logs = %s, want the repo skipped as live_pr", logs.String())
				}
			} else if live != nil || scans != 2 {
				t.Errorf("live = %+v, scans = %d; want the row declined, a new scan", live, scans)
			}
			if c.logged != "" && !strings.Contains(logs.String(), c.logged) {
				t.Errorf("logs = %s, want %s", logs.String(), c.logged)
			}
			if got := e.dayOutcome("t1", day2); got != store.DayNothingToScan {
				t.Errorf("outcome = %q, want %q", got, store.DayNothingToScan)
			}
		})
	}
}

// A Reporter that cannot settle leaves the live PR as it is: skipped.
func TestLivePRSkippedWithoutSettler(t *testing.T) {
	e := newEnv(t, 10)
	r := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	run := e.runner()
	run.d.Reporter = plainReporter{e.reporter}
	e.runDay(run, tm, day1)
	if _, err := store.InsertPR(t.Context(), e.db, store.NewPR{TeamSlug: "t1", Project: "PRJ", Repo: "a",
		Branch: "maloney/security-scan-" + day1, CommitID: r.head}, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.reporter.prClosed = func(string, string) (string, error) { return store.PRDeclined, nil }
	e.commit(r, "f02.go", vulnFile("f02"))
	e.runDay(run, tm, day2)
	if n := len(e.scans("t1")); n != 1 || e.reporter.settleCalls() != 0 {
		t.Errorf("scans = %d, settles = %d; want the repo skipped unasked", n, e.reporter.settleCalls())
	}
}

// plainReporter is a Reporter and no Settler.
type plainReporter struct{ f *fakeReporter }

func (p plainReporter) Report(ctx context.Context, tm *config.Team, scanID int64, mayOpen report.Gate) (report.Result, error) {
	return p.f.Report(ctx, tm, scanID, mayOpen)
}

// *-infra repos of a whole project are carved out; one named explicitly, in
// teams.yaml or in a repo claim, is scanned all the same, as is the rest.
// Archived repos are not.
func TestExplicitRepoNotExcluded(t *testing.T) {
	e := newEnv(t, 20)
	for _, slug := range []string{"app", "app-infra", "tools-infra"} {
		e.addRepo("PRJ", slug, goFiles(1))
	}
	e.addRepo("OPS", "deploy-infra", goFiles(1))
	e.addRepo("PRJ", "old", goFiles(1)).archived = true
	tm := team("t1", whole("PRJ"), config.ProjectScope{Key: "OPS", Repos: []string{"deploy-infra"}})
	if _, err := store.NewClaims(e.db).AddClaims(t.Context(), "t1", server,
		[]config.ProjectScope{{Key: "PRJ", Repos: []string{"tools-infra"}}}, "team:t1"); err != nil {
		t.Fatal(err)
	}

	e.runDay(e.runner(), tm, day1)
	var got []string
	for _, s := range e.scans("t1") {
		got = append(got, s.Project+"/"+s.Repo)
	}
	slices.Sort(got)
	if want := []string{"OPS/deploy-infra", "PRJ/app", "PRJ/tools-infra"}; !slices.Equal(got, want) {
		t.Errorf("scanned = %v, want %v", got, want)
	}
}

// Rows carry Bitbucket's spelling of project and repo, not teams.yaml's.
func TestBitbucketSpelling(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PLAT", "api", goFiles(1))
	tm := team("t1", config.ProjectScope{Key: "plat", Repos: []string{"Api"}})

	e.runDay(e.runner(), tm, day1)
	scans := e.scans("t1")
	if len(scans) != 1 || scans[0].Project != "PLAT" || scans[0].Repo != "api" || scans[0].Status != store.ScanCompleted {
		t.Fatalf("scans = %+v, want one completed PLAT/api", scans)
	}
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM findings
		WHERE project_key <> 'PLAT' OR repo_slug <> 'api'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("findings in another spelling = %d, %v", n, err)
	}
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM calls
		WHERE project_key <> 'PLAT' OR repo_slug <> 'api'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("calls in another spelling = %d, %v", n, err)
	}
}

// The rotation compares Bitbucket's spelling with the stored scans: a repo
// named in another case does not pass for one never scanned.
func TestRotationUsesBitbucketSpelling(t *testing.T) {
	e := newEnv(t, 10)
	aaa := e.addRepo("PLAT", "aaa", goFiles(1))
	api := e.addRepo("PLAT", "api", goFiles(1))
	tm := team("t1", config.ProjectScope{Key: "plat", Repos: []string{"aaa", "Api"}})

	e.runDay(e.runner(), tm, day1)
	scans := e.scans("t1")
	if len(scans) != 2 || scans[0].Repo != "aaa" || scans[1].Repo != "api" {
		t.Fatalf("day 1 scans = %+v, want aaa then api", scans)
	}
	e.commit(aaa, "f02.go", vulnFile("f02"))
	e.commit(api, "f02.go", vulnFile("f02"))
	e.scan.MaxCallsPerDay = 1

	e.runDay(e.runner(), tm, day2)
	scans = e.scans("t1")
	if len(scans) != 3 || scans[2].Repo != "aaa" {
		t.Errorf("day 2 scans = %+v, want aaa, scanned longest ago, next", scans)
	}
}

// A clone gone between days is fetched again and the same scan goes on.
func TestCloneGoneResumes(t *testing.T) {
	e := newEnv(t, 2)
	e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	s := e.lastScan("t1", "PRJ", "a")
	if err := e.git.Remove(gitrepo.Repo{Team: "t1", Project: "PRJ", Slug: "a"}); err != nil {
		t.Fatal(err)
	}

	e.runDay(e.runner(), tm, day2)
	got := e.lastScan("t1", "PRJ", "a")
	if got.ID != s.ID || got.Status != store.ScanCompleted || got.FilesScanned != 2 {
		t.Errorf("scan = %+v, want scan %d completed", got, s.ID)
	}
}

// A broken reader in the judge stops the day with the scan still running;
// the next day opens a fresh tree, judges and completes it.
func TestJudgeReaderBroken(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	r := e.runner()
	r.judge = func(context.Context, scan.JudgeDeps, scan.JudgeRequest) scan.JudgeRun {
		return scan.JudgeRun{Err: gitrepo.ErrReaderBroken}
	}
	if err := r.RunDay(waittest.Context(t), tm, day1); !errors.Is(err, gitrepo.ErrReaderBroken) {
		t.Fatalf("RunDay() = %v, want the broken reader", err)
	}
	if o := e.dayOutcome("t1", day1); o != store.DayFailed {
		t.Errorf("day 1 = %q, want failed", o)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanRunning || s.NextIndex != s.FilesTotal {
		t.Fatalf("scan = %+v, want running at the end of its order", s)
	}

	e.runDay(e.runner(), tm, day2)
	if s = e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted {
		t.Errorf("scan = %+v, want completed", s)
	}
	if rows, err := store.ScanFindings(t.Context(), e.db, s.ID, store.FindingUnjudged); err != nil || len(rows) != 0 {
		t.Errorf("unjudged = %d, %v", len(rows), err)
	}
	if n := e.model.calls(scan.SchemaName); n != 1 {
		t.Errorf("scan calls = %d, want the one chunk only", n)
	}
}

// A read error while judging counts as a failure at the cursor: the
// MaxFailures-th day in a row abandons the scan, frees the team's slot and
// removes the clone.
func TestJudgeReadErrorCounted(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	readErr := errors.New("read neighbour f01.go: object missing")
	for i, day := range []string{day1, day2, day3} {
		r := e.runner()
		r.judge = func(context.Context, scan.JudgeDeps, scan.JudgeRequest) scan.JudgeRun {
			return scan.JudgeRun{Err: readErr}
		}
		err := r.RunDay(waittest.Context(t), tm, day)
		s := e.lastScan("t1", "PRJ", "a")
		if i < MaxFailures-1 {
			if !errors.Is(err, readErr) {
				t.Fatalf("RunDay(%s) = %v, want the read error", day, err)
			}
			if s.Status != store.ScanRunning || s.FailedAttempts != i+1 {
				t.Fatalf("scan after %s = %+v, want running with %d failures", day, s, i+1)
			}
			continue
		}
		if err != nil {
			t.Fatalf("RunDay(%s) = %v", day, err)
		}
		if s.Status != store.ScanAbandoned || s.EndReason == nil || *s.EndReason != store.EndTooManyFailures {
			t.Errorf("scan after %s = %+v, want abandoned too_many_failures", day, s)
		}
	}
	if e.hasClone("t1", "PRJ", "a") {
		t.Error("abandoned scan's clone is still on disk")
	}
}

// A resume that changes nothing (no call, no cursor move) counts as a
// failure at the cursor, so it cannot hold the team's slot for good.
func TestNoProgressCounted(t *testing.T) {
	e := newEnv(t, 2)
	e.addRepo("PRJ", "a", goFiles(3))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning || s.NextIndex != 1 {
		t.Fatalf("scan after day 1 = %+v, want running at index 1", s)
	}
	for i, day := range []string{day2, day3, "2026-12-17"} {
		r := e.runner()
		// The budget is gone by the time resume reaches the scan's work.
		e.bb.setFail(func(method, _, _ string) error {
			if method == "RepoInfo" {
				r.d.Scan.MaxCallsPerDay = 0
			}
			return nil
		})
		err := r.RunDay(waittest.Context(t), tm, day)
		s := e.lastScan("t1", "PRJ", "a")
		if i < MaxFailures-1 {
			if err == nil {
				t.Fatalf("RunDay(%s) = nil, want the no-progress error", day)
			}
			if s.Status != store.ScanRunning || s.FailedAttempts != i+1 {
				t.Fatalf("scan after %s = %+v, want running with %d failures", day, s, i+1)
			}
			continue
		}
		if err != nil {
			t.Fatalf("RunDay(%s) = %v", day, err)
		}
		if s.Status != store.ScanAbandoned || s.EndReason == nil || *s.EndReason != store.EndTooManyFailures {
			t.Errorf("scan after %s = %+v, want abandoned too_many_failures", day, s)
		}
	}
}

// A judge call failing at the scan's end ends the day as a model failure
// with the scan running; the MaxFailures-th day in a row completes it with
// the finding left unjudged.
func TestJudgeFailureAtScanEnd(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	e.model.failJudges = MaxFailures
	tm := team("t1", whole("PRJ"))

	for i, day := range []string{day1, day2} {
		e.runDay(e.runner(), tm, day)
		if got := e.dayOutcome("t1", day); got != store.DayModelFailed {
			t.Errorf("%s outcome = %q, want %q", day, got, store.DayModelFailed)
		}
		s := e.lastScan("t1", "PRJ", "a")
		if s.Status != store.ScanRunning || s.FailedAttempts != i+1 {
			t.Fatalf("scan after %s = %+v, want running with %d failures", day, s, i+1)
		}
	}
	e.runDay(e.runner(), tm, day3)
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted {
		t.Fatalf("scan = %+v, want completed", s)
	}
	if rows, err := store.ScanFindings(t.Context(), e.db, s.ID, store.FindingUnjudged); err != nil || len(rows) != 1 {
		t.Errorf("unjudged = %d, %v; want the one finding", len(rows), err)
	}
	if got := e.reporter.counts(); got[s.ID] != 1 {
		t.Errorf("reports = %v", got)
	}
}

// A failed scan call ends the day as a model failure, the scan running at
// its cursor: the three failures in a row that abandon it fall on three
// days, and the next repo waits for the day after.
func TestModelFailureEndsDay(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(1))
	e.model.failScans = MaxFailures
	tm := team("t1", whole("PRJ"))

	for i, day := range []string{day1, day2, day3} {
		e.runDay(e.runner(), tm, day)
		if got := e.dayOutcome("t1", day); got != store.DayModelFailed {
			t.Errorf("%s outcome = %q, want %q", day, got, store.DayModelFailed)
		}
		a := e.lastScan("t1", "PRJ", "a")
		if i < MaxFailures-1 && (a.Status != store.ScanRunning || a.FailedAttempts != i+1) {
			t.Fatalf("a after %s = %+v, want running with %d failures", day, a, i+1)
		}
		if got := e.scannedRepos("t1"); !equalRepos(got, "a") {
			t.Fatalf("scans after %s = %v, want a only", day, got)
		}
	}
	// Day 1: a's profile and the failed call; then one failed call a day.
	if n := e.budgetUsed("t1", day1); n != 2 {
		t.Errorf("day 1 budget calls = %d, want 2", n)
	}
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanAbandoned || a.EndReason == nil || *a.EndReason != store.EndTooManyFailures {
		t.Errorf("a = %+v, want abandoned too_many_failures", a)
	}
	if e.hasClone("t1", "PRJ", "a") {
		t.Error("abandoned scan's clone is still on disk")
	}

	const day4 = "2026-12-17"
	e.runDay(e.runner(), tm, day4)
	if b := e.lastScan("t1", "PRJ", "b"); b.Status != store.ScanCompleted {
		t.Errorf("b = %+v, want completed", b)
	}
}

// Rate limits, a refused key and a key's budget cap end the day but count
// as no failure: the scan outlasts more of them than MaxFailures and
// completes once the model answers.
func TestGatewayRefusalsNotCounted(t *testing.T) {
	for name, fail := range map[string]struct {
		outcome llm.Outcome
		err     error
	}{
		"rate limit": {llm.OutcomeRateLimited, llmwire.ErrRateLimited},
		"auth":       {llm.OutcomeError, &llmwire.APIError{StatusCode: 401, Class: llmwire.ErrAuth}},
		"budget":     {llm.OutcomeError, &llmwire.APIError{StatusCode: 429, Type: "budget_exceeded"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 10)
			e.addRepo("PRJ", "a", goFiles(1))
			e.model.failScans = MaxFailures + 1
			e.model.failOutcome, e.model.failErr = fail.outcome, fail.err
			tm := team("t1", whole("PRJ"))

			days := []string{day1, day2, day3, "2026-12-17"}
			for _, day := range days {
				e.runDay(e.runner(), tm, day)
				if got := e.dayOutcome("t1", day); got != store.DayModelFailed {
					t.Fatalf("%s outcome = %q, want %q", day, got, store.DayModelFailed)
				}
				if a := e.lastScan("t1", "PRJ", "a"); a.Status != store.ScanRunning || a.FailedAttempts != 0 {
					t.Fatalf("a after %s = %+v, want running, no failure counted", day, a)
				}
			}
			e.runDay(e.runner(), tm, "2026-12-18")
			if a := e.lastScan("t1", "PRJ", "a"); a.Status != store.ScanCompleted {
				t.Errorf("a = %+v, want completed", a)
			}
			if n := e.model.calls(scan.SchemaName); n != len(days)+1 {
				t.Errorf("scan calls = %d, want one a day", n)
			}
		})
	}
}

// A failed profile call stores no profile and ends the day; the next day
// asks again and the scan goes on with the profile.
func TestProfileFailureRetried(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	e.model.failProfiles = 1
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.dayOutcome("t1", day1); got != store.DayModelFailed {
		t.Errorf("day 1 outcome = %q, want %q", got, store.DayModelFailed)
	}
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanRunning || a.RepoProfile != nil || a.FailedAttempts != 1 {
		t.Fatalf("a after day 1 = %+v, want running without a profile, one failure", a)
	}
	if n := e.model.calls(scan.SchemaName); n != 0 {
		t.Errorf("scan calls = %d, want none after the failed profile", n)
	}

	e.runDay(e.runner(), tm, day2)
	a = e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanCompleted || a.RepoProfile == nil || storedProfile(a) == "" {
		t.Errorf("a after day 2 = %+v, want completed with its profile", a)
	}
	if n := e.model.calls(scan.ProfileSchemaName); n != 2 {
		t.Errorf("profile calls = %d, want 2", n)
	}
}

// The MaxFailures-th failed profile call in a row stores the empty profile:
// the scan goes on without one the next day, its failures reset.
func TestProfileGivenUp(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	e.model.failProfiles = MaxFailures
	tm := team("t1", whole("PRJ"))

	for _, day := range []string{day1, day2, day3} {
		e.runDay(e.runner(), tm, day)
	}
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanRunning || a.RepoProfile == nil || storedProfile(a) != "" || a.FailedAttempts != 0 {
		t.Fatalf("a after day 3 = %+v, want running with the empty profile, failures reset", a)
	}
	e.runDay(e.runner(), tm, "2026-12-17")
	if a = e.lastScan("t1", "PRJ", "a"); a.Status != store.ScanCompleted {
		t.Errorf("a = %+v, want completed", a)
	}
	if n := e.model.calls(scan.ProfileSchemaName); n != MaxFailures {
		t.Errorf("profile calls = %d, want %d", n, MaxFailures)
	}
}

// Twelve files' findings in one chunk: a judge run shows ten files, the rest
// come back as NotShown and go to the next run.
func TestJudgeNotShownFedBack(t *testing.T) {
	e := newEnv(t, 10)
	e.scan.ChunkTokens = 1000
	e.addRepo("PRJ", "a", goFiles(12))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted {
		t.Fatalf("scan = %+v", s)
	}
	rows, err := store.ScanFindings(t.Context(), e.db, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 12 {
		t.Fatalf("findings = %d, want 12", len(rows))
	}
	for _, r := range rows {
		if r.Status != store.FindingNotCritical {
			t.Errorf("%s: status %s, want judged", r.File, r.Status)
		}
	}
	if n := e.model.calls(scan.JudgeSchemaName); n != 2 {
		t.Errorf("judge calls = %d, want 2 (ten files, then two)", n)
	}
}

// A judge run that shows nothing (the front files fit no call) rotates the
// first file to the back until every file was in front once.
func TestJudgeRotatesStalledFiles(t *testing.T) {
	e := newEnv(t, 10)
	e.scan.ChunkTokens = 1000
	e.addRepo("PRJ", "a", goFiles(3))
	tm := team("t1", whole("PRJ"))
	r := e.runner()
	var runs atomic.Int32
	r.judge = func(_ context.Context, _ scan.JudgeDeps, req scan.JudgeRequest) scan.JudgeRun {
		runs.Add(1)
		run := scan.JudgeRun{}
		if req.Candidates[0].Finding.File == "f01.go" {
			for _, c := range req.Candidates {
				run.Judged = append(run.Judged, scan.JudgedCandidate{Candidate: c})
				run.NotShown = append(run.NotShown, c.ID)
			}
			return run
		}
		run.Calls = []scan.JudgeCall{{Round: 1, Outcome: llm.OutcomeOK}}
		for _, c := range req.Candidates {
			if c.Finding.File == "f01.go" {
				run.Judged = append(run.Judged, scan.JudgedCandidate{Candidate: c})
				run.NotShown = append(run.NotShown, c.ID)
				continue
			}
			run.Judged = append(run.Judged, scan.JudgedCandidate{Candidate: c, Verdict: scan.VerdictNotCritical,
				Reason: "limited_impact", Judged: true})
		}
		return run
	}

	e.runDay(r, tm, day1)
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted {
		t.Fatalf("scan = %+v", s)
	}
	rows, err := store.ScanFindings(t.Context(), e.db, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		want := store.FindingNotCritical
		if row.File == "f01.go" {
			want = store.FindingUnjudged
		}
		if row.Status != want {
			t.Errorf("%s: %s, want %s", row.File, row.Status, want)
		}
	}
	// f01 in front: nothing; rotated: the other two judged; f01 alone: given up.
	if n := runs.Load(); n != 3 {
		t.Errorf("judge runs = %d, want 3", n)
	}
}

// The reporter is told once per completed scan; its error fails nothing.
func TestReporterOncePerScanErrorNotFatal(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(2))
	e.reporter.err = errors.New("bitbucket refused the PR")
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	scans := e.scans("t1")
	if len(scans) != 2 {
		t.Fatalf("scans = %+v", scans)
	}
	reports := func(want int, reported bool) {
		t.Helper()
		got := e.reporter.counts()
		for _, s := range e.scans("t1") {
			if s.Status != store.ScanCompleted || got[s.ID] != want || (s.ReportedAt != nil) != reported {
				t.Errorf("scan %d %s: reported %d times, reported_at %v; want completed, %d, %v",
					s.ID, s.Status, got[s.ID], s.ReportedAt, want, reported)
			}
		}
	}
	reports(1, false)
	if o := e.dayOutcome("t1", day1); o != store.DayNothingToScan {
		t.Errorf("outcome = %q, want the day to go on past the failed report", o)
	}

	// Each later day retries the failed reports first, until one goes
	// through; then never again.
	e.runDay(e.runner(), tm, day2)
	reports(2, false)
	e.reporter.mu.Lock()
	e.reporter.err = nil
	e.reporter.mu.Unlock()
	e.runDay(e.runner(), tm, day3)
	reports(3, true)
	e.runDay(e.runner(), tm, "2026-12-17")
	reports(3, true)
	if n := len(e.scans("t1")); n != 2 {
		t.Errorf("scans = %d, want no new scan: the heads did not move", n)
	}
}

// A report that went through but left a finding unposted is not settled:
// the scan is retried.
func TestPartialReportRetried(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.model.critical = true
	r := e.runner()
	r.d.Reporter = &skipMarks{fakeReporter: e.reporter}

	e.runDay(r, tm, day1)
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanCompleted || a.ReportedAt != nil {
		t.Fatalf("a = %+v, want completed and not reported", a)
	}
	if fs, err := store.UnreportedCritical(t.Context(), e.db, "t1", "PRJ", "a", a.CommitID); err != nil || len(fs) != 1 {
		t.Fatalf("a's findings to post = %d, %v; want the critical one", len(fs), err)
	}
	e.runDay(r, tm, day2)
	if got := e.reporter.counts()[a.ID]; got != 2 {
		t.Errorf("reports of a = %d, want the retry", got)
	}

	// The real reporter posts it: settled, no retry after.
	r.d.Reporter = e.reporter
	e.runDay(r, tm, day3)
	e.runDay(r, tm, "2026-12-17")
	if got := e.reporter.counts()[a.ID]; got != 3 {
		t.Errorf("reports of a = %d, want one more, then none", got)
	}
	if a = e.lastScan("t1", "PRJ", "a"); a.ReportedAt == nil {
		t.Error("a not marked reported")
	}
}

// skipMarks is a Reporter that answers nil and posts nothing.
type skipMarks struct{ *fakeReporter }

func (s *skipMarks) Report(_ context.Context, _ *config.Team, scanID int64, _ report.Gate) (report.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reports[scanID]++
	return report.Result{}, nil
}

// Files that need no call (here every line is over a chunk budget too small
// for any) still move the cursor and count: the completed scan has every
// file counted, and no scan call was made.
func TestTrailingSkipsCounted(t *testing.T) {
	e := newEnv(t, 10)
	e.scan.ChunkTokens = 3 // a heading and one rendered line cost 4
	e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanCompleted {
		t.Fatalf("a = %+v, want completed", a)
	}
	if a.FilesScanned+a.FilesSkipped != a.FilesTotal || a.FilesSkipped != 2 || a.NextIndex != a.FilesTotal {
		t.Errorf("a: scanned %d + skipped %d of %d, next %d; want every file counted",
			a.FilesScanned, a.FilesSkipped, a.FilesTotal, a.NextIndex)
	}
	if n := e.model.calls(scan.SchemaName); n != 0 {
		t.Errorf("scan calls = %d, want none", n)
	}
}

// A completed scan has every file of its order counted, scanned or skipped.
func TestCompletedScanCountsEveryFile(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(3))
	e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanCompleted || a.FilesScanned+a.FilesSkipped != a.FilesTotal || a.FilesTotal != 3 {
		t.Errorf("a = %+v, want completed with 3 files counted", a)
	}
}

// A day a shutdown left open is finished as interrupted when a later day
// starts; its running scan goes on in the later day.
func TestStaleDayInterrupted(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	if _, _, err := store.ClaimDay(t.Context(), e.db, "t1", day1, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	e.runDay(e.runner(), tm, day2)
	if got := e.dayOutcome("t1", day1); got != store.DayInterrupted {
		t.Errorf("day 1 = %q, want %q", got, store.DayInterrupted)
	}
	if got := e.dayOutcome("t1", day2); got != store.DayNothingToScan {
		t.Errorf("day 2 = %q, want %q", got, store.DayNothingToScan)
	}
}

// The runner keeps the day's repo list for the status page: exclusions
// applied, nothing before the first day.
func TestKnownRepos(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "a-infra", goFiles(1))
	tm := team("t1", whole("PRJ"))
	r := e.runner()
	if got := r.Repos("t1"); got != nil {
		t.Errorf("before a day = %v", got)
	}
	e.runDay(r, tm, day1)
	got := r.Repos("t1")
	if len(got) != 1 || got[0] != (store.RepoRef{Project: "PRJ", Repo: "a"}) {
		t.Errorf("repos = %v, want PRJ/a only", got)
	}
	got[0].Repo = "changed"
	if r.Repos("t1")[0].Repo != "a" {
		t.Error("Repos hands out its own slice")
	}
}

// A process started after the day's run finished lists the repos and does
// nothing else; that failing changes nothing about the day either.
func TestFinishedDayListsRepos(t *testing.T) {
	e := newEnv(t, 10)
	a := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	before, err := store.GetDay(t.Context(), e.db, "t1", day1)
	if err != nil || before == nil || before.FinishedAt == nil {
		t.Fatalf("day = %+v, %v; want it finished", before, err)
	}
	scans, fetches, calls := len(e.scans("t1")), len(e.fetches("t1", "PRJ", "a")), e.budgetUsed("t1", day1)
	// Work a day would find.
	e.commit(a, "new.go", vulnFile("fresh"))
	e.addRepo("PRJ", "b", goFiles(1))
	e.clock.Advance(time.Hour)
	unchanged := func(when string) {
		t.Helper()
		if s, f, c := len(e.scans("t1")), len(e.fetches("t1", "PRJ", "a")), e.budgetUsed("t1", day1); s != scans || f != fetches || c != calls {
			t.Errorf("%s: %d scans, %d fetches, %d calls; want %d, %d, %d", when, s, f, c, scans, fetches, calls)
		}
		if after, err := store.GetDay(t.Context(), e.db, "t1", day1); err != nil || !reflect.DeepEqual(after, before) {
			t.Errorf("%s: day = %+v, %v; want %+v", when, after, err, before)
		}
	}

	r := e.runner()
	e.bb.setFail(failList("PRJ"))
	e.runDay(r, tm, day1)
	if got := r.Repos("t1"); got != nil {
		t.Errorf("listing failed: repos = %v, want no list", got)
	}
	unchanged("listing failed")

	e.bb.setFail(nil)
	e.runDay(r, tm, day1)
	if got, want := r.Repos("t1"), []store.RepoRef{{Project: "PRJ", Repo: "a"}, {Project: "PRJ", Repo: "b"}}; !slices.Equal(got, want) {
		t.Errorf("repos = %v, want %v", got, want)
	}
	unchanged("listed")
}

// One team's day failing (a panic here) neither stops the other team's day
// nor its own next one.
func TestOneTeamFailingDoesNotStopTheOther(t *testing.T) {
	e := newEnv(t, 10)
	e.addRepo("PRJ", "a", goFiles(1))
	good, bad := team("good", whole("PRJ")), team("bad", whole("OPS"))
	var badDays atomic.Int32
	r, err := New(Deps{
		DB: e.db, Scan: e.scan, Git: e.git, Teams: []*config.Team{bad, good, team("off")},
		Forge: func(tm *config.Team) (Forge, error) {
			if tm.Slug == "bad" {
				badDays.Add(1)
				panic("forge client exploded")
			}
			return e.bb, nil
		},
		Model:    func(*config.Team) (scan.Asker, error) { return e.model, nil },
		Reporter: e.reporter, Now: e.clock.Now, Sleep: e.clock.Sleep, Count: lineCount,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.d.Teams[2].SecurityScan = false
	ctx, cancel := context.WithCancel(waittest.Context(t))
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	waittest.For(t, "both teams asleep after day 1", func() bool { return e.clock.sleepers() == 2 })
	if o := e.dayOutcome("bad", day1); o != store.DayFailed {
		t.Errorf("bad day 1 = %q, want failed", o)
	}
	if o := e.dayOutcome("good", day1); o != store.DayNothingToScan {
		t.Errorf("good day 1 = %q", o)
	}
	if s := e.lastScan("good", "PRJ", "a"); s.Status != store.ScanCompleted {
		t.Errorf("good's scan = %+v", s)
	}

	e.clock.Advance(24 * time.Hour)
	waittest.For(t, "both teams asleep after day 2", func() bool {
		d, err := store.GetDay(t.Context(), e.db, "good", day2)
		return err == nil && d != nil && d.FinishedAt != nil && badDays.Load() == 2 && e.clock.sleepers() == 2
	})
	if o := e.dayOutcome("bad", day2); o != store.DayFailed {
		t.Errorf("bad day 2 = %q, want failed again, but run", o)
	}
	if d, err := store.GetDay(t.Context(), e.db, "off", day1); err != nil || d != nil {
		t.Errorf("team with the scan off got day %+v, %v", d, err)
	}
	cancel()
	if err := waittest.Recv(t, "Run returns", done); err != nil {
		t.Errorf("Run() = %v", err)
	}
}

// Every line of a failed day carries its run_id, the one with the cause
// included.
func TestFailedDayLinesShareRunID(t *testing.T) {
	for name, client := range map[string]func() (Forge, error){
		"error": func() (Forge, error) { return nil, errors.New("client exploded") },
		"panic": func() (Forge, error) { panic("client exploded") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 10)
			r := e.runner()
			r.d.Teams = []*config.Team{team("t1", whole("PRJ"))}
			r.d.Forge = func(*config.Team) (Forge, error) { return client() }
			var logs bytes.Buffer
			r.log = slog.New(logging.NewECSHandler(&logs, slog.LevelDebug, "maloney", "test", nil))
			ctx, cancel := context.WithCancel(waittest.Context(t))
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- r.Run(ctx) }()
			waittest.For(t, "the team asleep after the day", func() bool { return e.clock.sleepers() == 1 })
			cancel()
			if err := waittest.Recv(t, "Run returns", done); err != nil {
				t.Fatalf("Run() = %v", err)
			}

			var msgs []string
			for l := range strings.Lines(logs.String()) {
				var line struct {
					Message string `json:"message"`
					TraceID string `json:"trace.id"`
					Err     string `json:"error.message"`
				}
				if err := json.Unmarshal([]byte(l), &line); err != nil {
					t.Fatalf("%v: %s", err, l)
				}
				msgs = append(msgs, line.Message)
				if line.TraceID != "t1/"+day1 {
					t.Errorf("trace.id = %q, want t1/%s: %s", line.TraceID, day1, l)
				}
				if line.Message == "scan_day_failed" && !strings.Contains(line.Err, "client exploded") {
					t.Errorf("no cause on the line: %s", l)
				}
			}
			if want := []string{"scan_day_started", "scan_day_finished", "scan_day_failed"}; !slices.Equal(msgs, want) {
				t.Errorf("lines = %q, want %q", msgs, want)
			}
		})
	}
}

func TestScanDay(t *testing.T) {
	r := &Runner{d: Deps{Scan: config.Scan{DayStartHour: 2, DayStartMinute: 30}}}
	zurich, err := time.LoadLocation("Europe/Zurich")
	if err != nil {
		t.Skip("no tzdata")
	}
	for _, c := range []struct {
		now       time.Time
		day       string
		nextStart time.Time
	}{
		{time.Date(2026, 12, 14, 2, 30, 0, 0, zurich), "2026-12-14", time.Date(2026, 12, 15, 2, 30, 0, 0, zurich)},
		{time.Date(2026, 12, 14, 2, 29, 0, 0, zurich), "2026-12-13", time.Date(2026, 12, 14, 2, 30, 0, 0, zurich)},
		{time.Date(2026, 12, 31, 23, 0, 0, 0, zurich), "2026-12-31", time.Date(2027, 1, 1, 2, 30, 0, 0, zurich)},
		// The night clocks go forward: the next start is 23 hours away.
		{time.Date(2027, 3, 27, 12, 0, 0, 0, zurich), "2027-03-27", time.Date(2027, 3, 28, 2, 30, 0, 0, zurich)},
	} {
		day, next := r.scanDay(c.now)
		if day != c.day || !next.Equal(c.nextStart) {
			t.Errorf("scanDay(%s) = %s, %s; want %s, %s", c.now, day, next, c.day, c.nextStart)
		}
	}
}

func TestRotateFirstFile(t *testing.T) {
	c := func(id int, file string) scan.Candidate {
		return scan.Candidate{ID: id, Finding: scan.Finding{File: file}}
	}
	got := rotateFirstFile([]scan.Candidate{c(1, "a"), c(2, "b"), c(3, "a"), c(4, "c")})
	var ids []int
	for _, x := range got {
		ids = append(ids, x.ID)
	}
	if !slices.Equal(ids, []int{2, 4, 1, 3}) {
		t.Errorf("rotateFirstFile = %v, want [2 4 1 3]", ids)
	}
}
