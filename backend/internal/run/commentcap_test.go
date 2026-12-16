package run

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/store"
)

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
