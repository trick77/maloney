package run

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// unjudged counts the scan's findings still waiting for the judge.
func (e *env) unjudged(scanID int64) int {
	e.t.Helper()
	rows, err := store.ScanFindings(e.t.Context(), e.db, scanID, store.FindingUnjudged)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(rows)
}

// The chunk that reaches the cap is the day's last: no second chunk, what
// was found is judged, the scan stays running at its cursor and the next day
// goes on from there.
func TestCostLimitStopsAfterChunk(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxNanoUSDPerDay = usd
	e.model.setPrice(scan.SchemaName, usd)
	e.addRepo("PRJ", "a", goFiles(3))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.dayOutcome("t1", day1); got != store.DayCostLimit {
		t.Errorf("day 1 outcome = %q, want %q", got, store.DayCostLimit)
	}
	if n := e.model.calls(scan.SchemaName); n != 1 {
		t.Errorf("day 1 scan calls = %d, want 1: the cap holds back the second", n)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanRunning || s.NextIndex != 1 {
		t.Fatalf("a after day 1 = %+v, want running at file 1", s)
	}
	if e.model.calls(scan.JudgeSchemaName) == 0 || e.unjudged(s.ID) != 0 {
		t.Errorf("day 1: %d judge calls, %d unjudged; want the chunk's findings judged",
			e.model.calls(scan.JudgeSchemaName), e.unjudged(s.ID))
	}

	e.runDay(e.runner(), tm, day2)
	if n := e.model.calls(scan.SchemaName); n != 2 {
		t.Errorf("scan calls after day 2 = %d, want 2", n)
	}
	if n := e.model.calls(scan.ProfileSchemaName); n != 1 {
		t.Errorf("profile calls = %d, want 1: the scan resumed", n)
	}
	files := e.model.scannedFiles()
	if len(files) != 2 || slices.Equal(files[0], files[1]) {
		t.Errorf("scanned = %v, want day 2 past day 1's file", files)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning || s.NextIndex != 2 {
		t.Errorf("a after day 2 = %+v, want running at file 2", s)
	}
	if got := e.dayOutcome("t1", day2); got != store.DayCostLimit {
		t.Errorf("day 2 outcome = %q, want %q", got, store.DayCostLimit)
	}
	if n := len(e.scans("t1")); n != 1 {
		t.Errorf("scans = %d, want the one resumed", n)
	}
}

// The judge's cost counts: the judging that completes a takes the day over
// the cap, so b gets no profile call. The judge itself is never held back.
func TestCostLimitCountsJudge(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxNanoUSDPerDay = usd
	e.model.setPrice(scan.SchemaName, 4*usd/10)
	e.model.setPrice(scan.JudgeSchemaName, 7*usd/10)
	e.addRepo("PRJ", "a", goFiles(1))
	e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "a") {
		t.Errorf("scans = %v, want a only", got)
	}
	if n := e.model.calls(scan.ProfileSchemaName); n != 1 {
		t.Errorf("profile calls = %d, want a's only", n)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted || e.unjudged(s.ID) != 0 || e.reporter.counts()[s.ID] != 1 {
		t.Errorf("a = %+v, %d unjudged, reported %d times; want completed, judged, reported", s, e.unjudged(s.ID),
			e.reporter.counts()[s.ID])
	}
	if got := e.dayOutcome("t1", day1); got != store.DayCostLimit {
		t.Errorf("outcome = %q, want %q", got, store.DayCostLimit)
	}
}

// A last chunk that crosses the cap still completes its scan: judged and
// reported the same day.
func TestCostLimitLastChunkCompletes(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxNanoUSDPerDay = usd
	e.model.setPrice(scan.SchemaName, 2*usd)
	e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted || e.unjudged(s.ID) != 0 || e.reporter.counts()[s.ID] != 1 {
		t.Errorf("a = %+v, %d unjudged, reported %d times; want completed, judged, reported", s, e.unjudged(s.ID),
			e.reporter.counts()[s.ID])
	}
	if e.model.calls(scan.JudgeSchemaName) == 0 {
		t.Error("no judge call past the cap")
	}
	if got := e.dayOutcome("t1", day1); got != store.DayCostLimit {
		t.Errorf("outcome = %q, want %q", got, store.DayCostLimit)
	}
}

// A day over the cap when it starts (a restart after the crossing call)
// makes no call.
func TestCostLimitDayStartsOver(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxNanoUSDPerDay = usd
	e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	paid := 3 * usd / 2
	site := store.CallSite{TeamSlug: "t1", Project: "PRJ", Repo: "a", Day: day1, Kind: store.CallScan}
	if _, err := store.InsertCall(t.Context(), e.db, store.CallOf(site, llm.OutcomeOK,
		llm.CallCost{Answered: true, Profile: "test", NanoUSD: &paid})); err != nil {
		t.Fatal(err)
	}

	e.runDay(e.runner(), tm, day1)
	for _, kind := range []string{scan.ProfileSchemaName, scan.SchemaName, scan.JudgeSchemaName} {
		if n := e.model.calls(kind); n != 0 {
			t.Errorf("%s calls = %d, want none", kind, n)
		}
	}
	if n := len(e.scans("t1")); n != 0 {
		t.Errorf("scans = %d, want none", n)
	}
	if got := e.dayOutcome("t1", day1); got != store.DayCostLimit {
		t.Errorf("outcome = %q, want %q", got, store.DayCostLimit)
	}
}

// Calls without a cost give the cap nothing to hold: the day scans on as
// without it, and says so once.
func TestCostLimitUnpriced(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxNanoUSDPerDay = 1
	e.addRepo("PRJ", "a", goFiles(3))
	tm := team("t1", whole("PRJ"))
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))

	e.runDay(r, tm, day1)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted {
		t.Errorf("a = %+v, want completed", s)
	}
	if n := e.model.calls(scan.SchemaName); n != 3 {
		t.Errorf("scan calls = %d, want 3", n)
	}
	if got := e.dayOutcome("t1", day1); got != store.DayNothingToScan {
		t.Errorf("outcome = %q, want %q", got, store.DayNothingToScan)
	}
	var warned []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "msg=cost_unpriced") {
			warned = append(warned, line)
		}
	}
	if len(warned) != 1 {
		t.Fatalf("cost_unpriced logged %d times, want once:\n%s", len(warned), logs.String())
	}
	if w := warned[0]; !strings.Contains(w, "level=WARN") || strings.Contains(w, "bot-token") {
		t.Errorf("cost_unpriced line = %q, want WARN, no token", w)
	}
}

// unpricedLines are the cost_unpriced lines of logs.
func unpricedLines(logs string) []string {
	var out []string
	for line := range strings.Lines(logs) {
		if strings.Contains(line, "msg=cost_unpriced") {
			out = append(out, line)
		}
	}
	return out
}

// A day with only some calls priced is measured short: said once, with the
// counts, though the priced ones give the cap something to hold.
func TestCostLimitPartlyUnpriced(t *testing.T) {
	e := newEnv(t, 20)
	e.model.setPrice(scan.ProfileSchemaName, usd/1000)
	e.model.setPrice(scan.JudgeSchemaName, usd/1000)
	e.addRepo("PRJ", "a", goFiles(3))
	tm := team("t1", whole("PRJ"))
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))

	e.runDay(r, tm, day1)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted {
		t.Errorf("a = %+v, want completed", s)
	}
	warned := unpricedLines(logs.String())
	if len(warned) != 1 {
		t.Fatalf("cost_unpriced logged %d times, want once:\n%s", len(warned), logs.String())
	}
	if w := warned[0]; !strings.Contains(w, "level=WARN") || !strings.Contains(w, "calls=") ||
		!strings.Contains(w, "priced=") || strings.Contains(w, "priced=0 ") {
		t.Errorf("cost_unpriced line = %q, want WARN with the counts, priced calls among them", w)
	}
}

// A call that never got an answer costs nothing: on a day whose answered
// calls are all priced it is no reason to warn.
func TestCostLimitUnansweredNoWarning(t *testing.T) {
	e := newEnv(t, 20)
	for _, schema := range []string{scan.ProfileSchemaName, scan.SchemaName, scan.JudgeSchemaName} {
		e.model.setPrice(schema, usd/1000)
	}
	e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))
	site := store.CallSite{TeamSlug: "t1", Project: "PRJ", Repo: "a", Day: day1, Kind: store.CallScan}
	if _, err := store.InsertCall(t.Context(), e.db, store.CallOf(site, llm.OutcomeError,
		llm.CallCost{Profile: "test"})); err != nil {
		t.Fatal(err)
	}
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))

	e.runDay(r, tm, day1)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted {
		t.Errorf("a = %+v, want completed", s)
	}
	if warned := unpricedLines(logs.String()); len(warned) != 0 {
		t.Errorf("cost_unpriced logged for a call without an answer:\n%s", logs.String())
	}
}

// The limit that stops the next call names the day: the call budget before
// the cost cap when both hold, the cost cap before the repo limit.
func TestCostLimitPrecedence(t *testing.T) {
	t.Run("budget before cost", func(t *testing.T) {
		e := newEnv(t, 2)
		e.scan.MaxNanoUSDPerDay = usd
		e.model.setPrice(scan.SchemaName, usd)
		e.addRepo("PRJ", "a", goFiles(3))
		e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
		if got := e.dayOutcome("t1", day1); got != store.DayBudgetSpent {
			t.Errorf("outcome = %q, want %q", got, store.DayBudgetSpent)
		}
	})
	t.Run("cost before budget left", func(t *testing.T) {
		e := newEnv(t, 3)
		e.scan.MaxNanoUSDPerDay = usd
		e.model.setPrice(scan.SchemaName, usd)
		e.addRepo("PRJ", "a", goFiles(3))
		e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
		if got := e.dayOutcome("t1", day1); got != store.DayCostLimit {
			t.Errorf("outcome = %q, want %q", got, store.DayCostLimit)
		}
		if n := e.budgetUsed("t1", day1); n != 2 {
			t.Errorf("budget calls = %d, want 2 of 3", n)
		}
	})
	t.Run("cost before repo limit", func(t *testing.T) {
		e := newEnv(t, 20)
		e.scan.MaxNanoUSDPerDay = usd
		e.scan.MaxReposPerDay = 1
		e.model.setPrice(scan.SchemaName, usd)
		e.addRepo("PRJ", "a", goFiles(1))
		e.addRepo("PRJ", "b", goFiles(1))
		e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
		if got := e.dayOutcome("t1", day1); got != store.DayCostLimit {
			t.Errorf("outcome = %q, want %q", got, store.DayCostLimit)
		}
	})
}
