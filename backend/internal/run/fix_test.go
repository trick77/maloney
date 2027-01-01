package run

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"
	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// fixEnv is an env whose judge rates everything critical and whose fix calls
// have room for a fixture file (about 8 tokens). A chunk holds some 12 of
// them, below the findings one scan answer may have.
func fixEnv(t *testing.T, maxCalls int) *env {
	t.Helper()
	e := newEnv(t, maxCalls)
	e.model.critical = true
	e.scan.ChunkTokens = 10 * fixShare
	// store.FixCalls compares the scan's start with the wall clock the ledger
	// rows are stamped with: well behind it, whatever the machine's says.
	e.clock.now = e.clock.now.AddDate(-5, 0, 0)
	return e
}

// findings are the scan's findings, by id.
func (e *env) findings(scanID int64) []store.Finding {
	e.t.Helper()
	fs, err := store.ScanFindings(e.t.Context(), e.db, scanID)
	if err != nil {
		e.t.Fatal(err)
	}
	return fs
}

// fixOf is the finding's fix status and reason as "status/reason", "" for
// none.
func fixOf(f store.Finding) string {
	if f.FixStatus == nil {
		return ""
	}
	if f.FixReason == nil {
		return *f.FixStatus
	}
	return *f.FixStatus + "/" + *f.FixReason
}

// fixCounts counts the scan's findings by fixOf.
func (e *env) fixCounts(scanID int64) map[string]int {
	e.t.Helper()
	out := map[string]int{}
	for _, f := range e.findings(scanID) {
		out[fixOf(f)]++
	}
	return out
}

// wantFixCalls checks the fix calls made and the ledger's rows of them.
func (e *env) wantFixCalls(n int) {
	e.t.Helper()
	if calls, rows := e.model.calls(scan.FixSchemaName), e.callRows("t1", store.CallFix); calls != n || rows != n {
		e.t.Errorf("fix calls = %d with %d ledger rows, want %d", calls, rows, n)
	}
}

// wantCompleted checks that the repo's last scan completed without a failure
// and was reported once, and returns it.
func (e *env) wantCompleted(repo string) *store.Scan {
	e.t.Helper()
	s := e.lastScan("t1", "PRJ", repo)
	if s.Status != store.ScanCompleted || s.FailedAttempts != 0 || e.reporter.counts()[s.ID] != 1 {
		e.t.Fatalf("scan = %+v, reported %d times; want completed, no failure, reported once", s,
			e.reporter.counts()[s.ID])
	}
	return s
}

// A new critical finding gets one fix call, its proposal stored before the
// scan is reported; the log names neither the code nor the hint.
func TestFixProposed(t *testing.T) {
	e := fixEnv(t, 20)
	e.addRepo("PRJ", "a", goFiles(1))
	r := e.runner()
	var logs bytes.Buffer
	r.log = slog.New(slog.NewTextHandler(&logs, nil))

	e.runDay(r, team("t1", whole("PRJ")), day1)
	s := e.wantCompleted("a")
	e.wantFixCalls(1)
	fs := e.findings(s.ID)
	if len(fs) != 1 || fixOf(fs[0]) != store.FixProposed || fs[0].FixLine != 4 || fs[0].FixEndLine != 4 ||
		fs[0].FixReplacement != fixedLine || fs[0].FixHint != fixHint {
		t.Errorf("findings = %+v, want one with the proposal", fs)
	}
	got := logs.String()
	if strings.Count(got, "msg=fix_proposed") != 1 || !strings.Contains(got, "status=proposed") {
		t.Errorf("logs = %s, want one fix_proposed", got)
	}
	if strings.Contains(got, "bind(input)") || strings.Contains(got, "Bind the input") {
		t.Errorf("the proposal is in the logs: %s", got)
	}
}

// A fix call without a usable answer costs its finding the proposal; the scan
// completes without a failure at its cursor and is reported, the day ends as
// any other. What the finding's own prompt or answer brought about leaves the
// next finding its call; anything else would meet that one too, and ends them.
func TestFixCallFailed(t *testing.T) {
	api := func(status int, message string) error { return &llmwire.APIError{StatusCode: status, Message: message} }
	for name, c := range map[string]struct {
		garble  bool
		outcome llm.Outcome
		err     error
		goesOn  bool
	}{
		"unparseable":  {garble: true, outcome: llm.OutcomeUnparseable, goesOn: true},
		"too large":    {outcome: llm.OutcomeTooLarge, err: api(413, "too long"), goesOn: true},
		"refused":      {outcome: llm.OutcomeError, err: api(400, "content filter"), goesOn: true},
		"timed out":    {outcome: llm.OutcomeTimedOut, err: llmwire.ErrCallCap},
		"rate limited": {outcome: llm.OutcomeRateLimited, err: llmwire.ErrRateLimited},
		"key refused":  {outcome: llm.OutcomeError, err: llmwire.ErrAuth},
		"key budget":   {outcome: llm.OutcomeError, err: api(400, "Budget has been exceeded")},
		"gateway down": {outcome: llm.OutcomeError, err: api(502, "bad gateway")},
		"no transport": {outcome: llm.OutcomeError, err: errors.New("connection refused")},
	} {
		t.Run(name, func(t *testing.T) {
			e := fixEnv(t, 20)
			if c.garble {
				e.model.garbleFixes = 1
			} else {
				e.model.failFixes, e.model.fixOutcome, e.model.fixErr = 1, c.outcome, c.err
			}
			e.addRepo("PRJ", "a", goFiles(5))

			e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
			s := e.wantCompleted("a")
			calls, rest := 1, store.FixSkipped+"/"+store.FixReasonModelUnavailable
			if c.goesOn {
				calls, rest = 5, store.FixProposed
			}
			e.wantFixCalls(calls)
			failed := store.FixFailed + "/" + c.outcome.String()
			if got := e.fixCounts(s.ID); fixOf(e.findings(s.ID)[0]) != failed || got[failed] != 1 || got[rest] != 4 {
				t.Errorf("fixes = %v, want the first %s, the other 4 %s", got, failed, rest)
			}
			if got := e.dayOutcome("t1", day1); got != store.DayNothingToScan {
				t.Errorf("outcome = %q, want %q", got, store.DayNothingToScan)
			}
		})
	}
}

// The scan's rows are purged during its first fix call: that call stays in the
// ledger once, none follows, and the scan ends as on a purge at any other time.
func TestFixPurged(t *testing.T) {
	e := fixEnv(t, 20)
	e.addRepo("OPS", "a", goFiles(3))
	e.addRepo("PRJ", "b", map[string]string{"clean.go": "package main\n"})
	e.claim("t1", whole("OPS"))
	e.model.onFix = func(int) { e.unclaim(t.Context(), "t1", true, whole("OPS")) }

	e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
	e.wantFixCalls(1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "b") || e.hasClone("t1", "OPS", "a") {
		t.Errorf("scans = %v, want b alone and a's clone gone", got)
	}
	if got := e.dayOutcome("t1", day1); got != store.DayNothingToScan {
		t.Errorf("outcome = %q, want %q", got, store.DayNothingToScan)
	}
}

// A finding muted during its fix call gets no proposal and costs no other its
// own.
func TestFixOfMuted(t *testing.T) {
	e := fixEnv(t, 20)
	e.addRepo("PRJ", "a", goFiles(3))
	e.model.onFix = func(n int) {
		if n == 1 {
			if _, err := e.db.ExecContext(t.Context(), `UPDATE findings SET status = 'muted' WHERE file = 'f01.go'`); err != nil {
				t.Error(err)
			}
		}
	}
	e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
	s := e.wantCompleted("a")
	e.wantFixCalls(3)
	if got := e.fixCounts(s.ID); got[""] != 1 || got[store.FixProposed] != 2 {
		t.Errorf("fixes = %v, want 2 proposed, none for the muted one", got)
	}
}

// Only a new critical finding that is no hardcoded secret is asked for; one
// found again by a later scan is not.
func TestFixOnlyNewCritical(t *testing.T) {
	e := fixEnv(t, 20)
	e.model.minor, e.model.secrets = []string{"f01.go"}, []string{"f02.go"}
	repo := e.addRepo("PRJ", "a", goFiles(3))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	e.wantFixCalls(1)
	for _, f := range e.findings(e.wantCompleted("a").ID) {
		status, fix := store.FindingCritical, ""
		switch f.File {
		case "f01.go":
			status = store.FindingNotCritical
		case "f03.go":
			fix = store.FixProposed
		}
		if f.Status != status || fixOf(f) != fix || (f.File == "f02.go") != (f.Category == scan.CategoryHardcodedSecret) {
			t.Errorf("%s (%s) = %s, fix %q; want %s, fix %q", f.File, f.Category, f.Status, fixOf(f), status, fix)
		}
	}

	e.commit(repo, "f03.go", vulnFile("f03")+"// more\n")
	e.runDay(e.runner(), tm, day2)
	e.wantFixCalls(1)
	fs := e.findings(e.wantCompleted("a").ID)
	if len(fs) != 1 || fs[0].RepeatOf == nil || fixOf(fs[0]) != "" {
		t.Errorf("day 2's findings = %+v, want one repeat without a fix", fs)
	}
}

// Evidence that holds a secret leaves its finding without a call and a status;
// a class name that only masking takes for one does not.
func TestFixWithheld(t *testing.T) {
	e := fixEnv(t, 20)
	e.scan.ChunkTokens = 100 * fixShare
	java := func(line string) string { return "class A {\n\n  void f() {\n    " + line + " // VULN\n  }\n}\n" }
	e.addRepo("PRJ", "a", map[string]string{
		"Read.java": java("new ObjectInputStream(new ByteArrayInputStream(data));"),
		"Db.java":   java(`String dbPassword = "Winter2026!prod";`),
	})

	e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
	s := e.wantCompleted("a")
	e.wantFixCalls(1)
	fs := e.findings(s.ID)
	if len(fs) != 2 {
		t.Fatalf("findings = %+v, want 2", fs)
	}
	for _, f := range fs {
		want := map[string]string{"Read.java": store.FixProposed}[f.File]
		if f.Status != store.FindingCritical || !f.HasSecret || f.Category == scan.CategoryHardcodedSecret || fixOf(f) != want {
			t.Errorf("%s (%s) = %s, masked %t, fix %q; want critical, masked, fix %q", f.File, f.Category, f.Status,
				f.HasSecret, fixOf(f), want)
		}
	}
}

// A missed finding the judge is asked about again gets no second fix call,
// held or cleared; a new critical one of the same scan gets its own.
func TestFixNoneForRecheck(t *testing.T) {
	for name, held := range map[string]bool{"held": true, "cleared": false} {
		t.Run(name, func(t *testing.T) {
			e := fixEnv(t, 20)
			tm := missedOn(e, 1, "f01.go")
			e.wantFixCalls(1)
			r, fixes := e.clearing(), 1
			if held {
				e.commit(e.repoOf("PRJ", "a"), "f02.go", vulnFile("f02"))
				r, fixes = e.runner(), 2
			}

			e.runDay(r, tm, day2)
			s := e.wantCompleted("a")
			if n := e.judgeCalls(s.ID); n == 0 {
				t.Error("no judge call, want the recheck")
			}
			e.wantFixCalls(fixes)
			first := e.fileRows("f01.go")[0]
			if (first.ResolvedAt == nil) != held || fixOf(first) != store.FixProposed {
				t.Errorf("finding = %+v, want held %t and its first proposal kept", first, held)
			}
			for _, f := range e.findings(s.ID) {
				if want := map[bool]string{true: store.FixProposed}[f.File == "f02.go"]; fixOf(f) != want {
					t.Errorf("%s (%s): fix %q, want %q", f.File, f.Status, fixOf(f), want)
				}
			}
		})
	}
}

// The day's spend limit holds the fix calls back, the day's calls used up do
// not; with both the spend limit still does.
func TestFixDayLimits(t *testing.T) {
	for name, c := range map[string]struct {
		maxCalls int
		price    int64
		calls    int
		fix      string
		outcome  string
	}{
		"spend limit": {20, usd, 0, store.FixSkipped + "/" + store.FixReasonDayCost, store.DayCostLimit},
		// The profile and the one chunk.
		"call cap": {2, usd / 1000, 2, store.FixProposed, store.DayBudgetSpent},
		"both":     {2, usd, 0, store.FixSkipped + "/" + store.FixReasonDayCost, store.DayBudgetSpent},
	} {
		t.Run(name, func(t *testing.T) {
			e := fixEnv(t, c.maxCalls)
			e.scan.MaxNanoUSDPerDay = usd
			e.model.setPrice(scan.SchemaName, c.price)
			e.addRepo("PRJ", "a", goFiles(2))

			e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
			s := e.wantCompleted("a")
			e.wantFixCalls(c.calls)
			if got := e.fixCounts(s.ID); got[c.fix] != 2 {
				t.Errorf("fixes = %v, want 2 %s", got, c.fix)
			}
			if got := e.dayOutcome("t1", day1); got != c.outcome {
				t.Errorf("outcome = %q, want %q", got, c.outcome)
			}
		})
	}
}

// The fix call that reaches the day's spend limit is the last one.
func TestFixCostCounts(t *testing.T) {
	e := fixEnv(t, 20)
	e.scan.MaxNanoUSDPerDay = usd
	e.model.setPrice(scan.FixSchemaName, usd/2)
	e.addRepo("PRJ", "a", goFiles(3))

	e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
	s := e.wantCompleted("a")
	e.wantFixCalls(2)
	if got := e.fixCounts(s.ID); got[store.FixProposed] != 2 || got[store.FixSkipped+"/"+store.FixReasonDayCost] != 1 {
		t.Errorf("fixes = %v, want 2 proposed, 1 held back", got)
	}
}

// A scan makes store.MaxFixCalls fix calls and no more, a shutdown in the
// midst of them included: the call it cut counts.
func TestFixLimit(t *testing.T) {
	const n = store.MaxFixCalls + 3
	limited := store.FixSkipped + "/" + store.FixReasonLimit
	t.Run("one run", func(t *testing.T) {
		e := fixEnv(t, 50)
		e.addRepo("PRJ", "a", goFiles(n))
		e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
		s := e.wantCompleted("a")
		e.wantFixCalls(store.MaxFixCalls)
		if got := e.fixCounts(s.ID); got[store.FixProposed] != store.MaxFixCalls || got[limited] != 3 {
			t.Errorf("fixes = %v, want %d proposed, 3 %s", got, store.MaxFixCalls, limited)
		}
	})
	t.Run("resumed", func(t *testing.T) {
		e := fixEnv(t, 50)
		e.addRepo("PRJ", "a", goFiles(n))
		tm := team("t1", whole("PRJ"))
		const cut = store.MaxFixCalls - 1
		e.shutdownAtFix(tm, cut)
		e.wantFixCalls(cut)

		e.runDay(e.runner(), tm, day1)
		s := e.wantCompleted("a")
		e.wantFixCalls(store.MaxFixCalls)
		if got := e.fixCounts(s.ID); got[store.FixProposed] != cut || got[limited] != n-cut {
			t.Errorf("fixes = %v, want %d proposed, %d %s", got, cut, n-cut, limited)
		}
	})
}

// shutdownAtFix runs day 1 until a shutdown during its n-th fix call.
func (e *env) shutdownAtFix(tm *config.Team, n int) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(waittest.Context(e.t))
	defer cancel()
	e.model.onFix = func(i int) {
		if i == n {
			cancel()
		}
	}
	if err := e.runner().RunDay(ctx, tm, day1); !errors.Is(err, context.Canceled) {
		e.t.Fatalf("RunDay() = %v, want canceled", err)
	}
	e.model.onFix = nil
}

// A shutdown during a fix call leaves the call in the ledger and the finding
// without a status; the resumed scan asks again and completes.
func TestFixShutdown(t *testing.T) {
	e := fixEnv(t, 20)
	e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))
	e.shutdownAtFix(tm, 1)
	e.wantFixCalls(1)
	s := e.lastScan("t1", "PRJ", "a")
	if got := e.fixCounts(s.ID); s.Status != store.ScanRunning || s.FailedAttempts != 0 || got[""] != 2 {
		t.Fatalf("after the shutdown: scan %+v, fixes %v; want it running, no failure, no fix status", s, got)
	}

	e.runDay(e.runner(), tm, day1)
	if got := e.wantCompleted("a"); got.ID != s.ID {
		t.Errorf("scan %d completed, want the resumed %d", got.ID, s.ID)
	}
	e.wantFixCalls(3)
	if got := e.fixCounts(s.ID); got[store.FixProposed] != 2 {
		t.Errorf("fixes = %v, want 2 proposed", got)
	}
}

// A finding whose file cannot be read, or does not fit the call, is passed
// over without one; the others are still asked for.
func TestFixPassedOver(t *testing.T) {
	t.Run("unreadable", func(t *testing.T) {
		e := fixEnv(t, 20)
		e.addRepo("PRJ", "a", goFiles(2))
		r := e.runner()
		judge := r.judge
		r.judge = func(ctx context.Context, deps scan.JudgeDeps, req scan.JudgeRequest) scan.JudgeRun {
			run := judge(ctx, deps, req)
			if _, err := e.db.ExecContext(ctx, `UPDATE findings SET file = 'gone.go' WHERE file = 'f01.go'`); err != nil {
				t.Error(err)
			}
			return run
		}
		e.runDay(r, team("t1", whole("PRJ")), day1)
		s := e.wantCompleted("a")
		e.wantFixCalls(1)
		if got := e.fixCounts(s.ID); got[store.FixSkipped+"/"+fixUnreadable] != 1 || got[store.FixProposed] != 1 {
			t.Errorf("fixes = %v, want one unreadable, one proposed", got)
		}
	})
	t.Run("too large", func(t *testing.T) {
		e := fixEnv(t, 20)
		e.scan.ChunkTokens = 10 // one token for the fix call
		e.addRepo("PRJ", "a", goFiles(2))
		e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
		s := e.wantCompleted("a")
		e.wantFixCalls(0)
		if got := e.fixCounts(s.ID); got[store.FixSkipped+"/"+fixTooLarge] != 2 {
			t.Errorf("fixes = %v, want both too large", got)
		}
	})
}
