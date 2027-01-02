package run

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// clearingModel is the fake model with a judge that drops every candidate.
type clearingModel struct{ *fakeModel }

func (m clearingModel) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	text, cost, o, err := m.fakeModel.Ask(ctx, system, user, schema)
	if schema.Name != scan.JudgeSchemaName || o != llm.OutcomeOK {
		return text, cost, o, err
	}
	var ans struct {
		Verdicts []map[string]any `json:"verdicts"`
		Needs    []any            `json:"needs"`
	}
	if err := json.Unmarshal([]byte(text), &ans); err != nil {
		return "", cost, llm.OutcomeError, err
	}
	for _, v := range ans.Verdicts {
		v["verdict"], v["reason"], v["proof"] = scan.VerdictDropped, "not_a_vulnerability", []string{}
	}
	return mustJSON(ans), cost, o, nil
}

// clearing is runner with a judge that drops every candidate.
func (e *env) clearing() *Runner {
	e.t.Helper()
	r := e.runner()
	r.d.Model = func(*config.Team) (scan.Asker, error) { return clearingModel{e.model}, nil }
	return r
}

// judgeCalls counts the scan's judge calls in the ledger.
func (e *env) judgeCalls(scanID int64) int {
	e.t.Helper()
	var n int
	if err := e.db.QueryRowContext(e.t.Context(), `SELECT count(*) FROM calls WHERE scan_id = ? AND kind = ?`,
		scanID, store.CallJudge).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// fileRows are the findings stored for a file of PRJ/a, oldest first.
func (e *env) fileRows(file string) []store.Finding {
	e.t.Helper()
	rows, err := store.FileFindings(e.t.Context(), e.db, "t1", "PRJ", "a", file)
	if err != nil {
		e.t.Fatal(err)
	}
	return rows
}

// missedOn scans PRJ/a of n files on day one, then changes the named ones,
// their flagged line one further down and the model blind to it.
func missedOn(e *env, n int, files ...string) *config.Team {
	e.t.Helper()
	repo := e.addRepo("PRJ", "a", goFiles(n))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	for _, f := range files {
		e.commit(repo, f, "// checked by the caller now\n"+vulnFile(strings.TrimSuffix(f, ".go")))
	}
	e.model.blind = files
	return tm
}

// logTo has the runner log into the buffer returned.
func logTo(r *Runner) *bytes.Buffer {
	var logs bytes.Buffer
	r.log = slog.New(logging.NewECSHandler(&logs, slog.LevelDebug, "maloney", "test", nil))
	return &logs
}

// linesOf are the log lines of the event.
func linesOf(logs *bytes.Buffer, event string) []string {
	var out []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, `"message":"`+event+`"`) {
			out = append(out, line)
		}
	}
	return out
}

// A missed finding the judge still holds, critical or not, stays open with the
// verdict it had and is seen at the scan that missed it. Its file is not
// put to the judge again while it stays as it is.
func TestRecheckHeld(t *testing.T) {
	const file = "f01.go"
	for name, tc := range map[string]struct {
		critical bool // the verdict of day one
		now      bool // the judge's on day two
	}{
		"not critical":             {},
		"critical":                 {critical: true, now: true},
		"critical, lower now":      {critical: true},
		"not critical, higher now": {now: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 20)
			e.model.critical = tc.critical
			tm := missedOn(e, 2, file)
			before := e.fileRows(file)
			if len(before) != 1 {
				t.Fatalf("rows after day 1 = %+v, want the finding", before)
			}
			e.model.critical = tc.now
			r := e.runner()
			logs := logTo(r)
			e.runDay(r, tm, day2)

			second := e.lastScan("t1", "PRJ", "a")
			if second.Status != store.ScanCompleted || e.judgeCalls(second.ID) != 1 {
				t.Fatalf("scan 2 = %+v, %d judge calls; want it completed with one", second, e.judgeCalls(second.ID))
			}
			rows := e.fileRows(file)
			if len(rows) != 2 || !reflect.DeepEqual(rows[0], before[0]) {
				t.Fatalf("rows = %+v, want the finding as it was, %+v, and its sighting", rows, before[0])
			}
			s := rows[1]
			if s.Status != store.FindingRepeat || s.ScanID != second.ID || s.RepeatOf == nil || *s.RepeatOf != rows[0].ID ||
				s.FileOID == nil || *s.FileOID == *before[0].FileOID || s.Line != before[0].Line+1 || s.Day != day2 {
				t.Errorf("sighting = %+v, want a repeat by scan %d, a line further down", s, second.ID)
			}
			listed, err := store.ListFindings(t.Context(), e.db, store.FindingFilter{Team: "t1", States: []string{store.StateOpen}})
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(listed, func(l store.ListedFinding) bool { return l.Finding.ID == rows[0].ID })
			if i < 0 || listed[i].Seen != (store.Sighting{ScanID: second.ID, CommitID: second.CommitID, Line: s.Line, EndLine: s.EndLine}) {
				t.Errorf("open = %+v, want the finding seen at scan 2", listed)
			}
			// The fake reporter stamps what it was given to post.
			if got := s.ReportedAt != nil; got != tc.critical {
				t.Errorf("sighting posted %v, want %v", got, tc.critical)
			}
			if got := linesOf(logs, "finding_rechecked"); len(got) != 1 || !strings.Contains(got[0], `"held":true`) ||
				!strings.Contains(got[0], `"team":"t1"`) {
				t.Errorf("finding_rechecked = %q, want one line, held, of team t1", got)
			}
			if got := linesOf(logs, "finding_resolved"); len(got) != 0 || strings.Contains(logs.String(), "SELECT") {
				t.Errorf("logs = %s\nwant nothing resolved and no evidence", logs)
			}

			// Due again, unchanged.
			e.forgetFile(file)
			e.commit(e.repoOf("PRJ", "a"), "f02.go", vulnFile("f02")+"// moves the head\n")
			e.runDay(e.runner(), tm, day3)
			third := e.lastScan("t1", "PRJ", "a")
			if third.ID == second.ID || third.Status != store.ScanCompleted || e.judgeCalls(third.ID) != 0 {
				t.Errorf("scan 3 = %+v, %d judge calls; want a completed one without any", third, e.judgeCalls(third.ID))
			}
			if files := e.model.scannedFiles(); !slices.Contains(files[len(files)-2], file) {
				t.Errorf("day 3 read %v, want %s among them", files, file)
			}
			if rows := e.fileRows(file); len(rows) != 2 || rows[0].ResolvedAt != nil {
				t.Errorf("rows after day 3 = %+v, want the finding open, seen no more", rows)
			}
		})
	}
}

// repoOf is the repository served as project/slug.
func (e *env) repoOf(project, slug string) *fakeRepo {
	e.t.Helper()
	r, err := e.bb.repo(project, slug)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// One the judge drops is resolved by the scan that missed it.
func TestRecheckCleared(t *testing.T) {
	e := newEnv(t, 20)
	tm := missedOn(e, 1, "f01.go")
	r := e.clearing()
	logs := logTo(r)
	e.runDay(r, tm, day2)

	second := e.lastScan("t1", "PRJ", "a")
	rows := e.fileRows("f01.go")
	if second.Status != store.ScanCompleted || len(rows) != 1 {
		t.Fatalf("scan 2 = %+v, rows %+v; want it completed and no sighting", second, rows)
	}
	if f := rows[0]; f.ResolvedAt == nil || f.ResolvedReason == nil || *f.ResolvedReason != store.ResolvedJudgeCleared ||
		f.ResolvedScanID == nil || *f.ResolvedScanID != second.ID || f.Status != store.FindingNotCritical {
		t.Errorf("finding = %+v, want it cleared by scan %d, its verdict kept", f, second.ID)
	}
	if got := linesOf(logs, "finding_rechecked"); len(got) != 1 || !strings.Contains(got[0], `"held":false`) ||
		!strings.Contains(got[0], `"judge_reason":"not_a_vulnerability"`) {
		t.Errorf("finding_rechecked = %q, want one line, not held", got)
	}
	if got := linesOf(logs, "finding_resolved"); len(got) != 1 || !strings.Contains(got[0], `"reason":"judge_cleared"`) ||
		!strings.Contains(got[0], `"team":"t1"`) {
		t.Errorf("finding_resolved = %q, want one line, cleared, of team t1", got)
	}
}

// A failing judge ends the day with the scan running; the MaxFailures-th in a
// row lets it complete, the finding still open.
func TestRecheckNoVerdict(t *testing.T) {
	e := newEnv(t, 20)
	tm := missedOn(e, 1, "f01.go")
	e.model.failJudges = MaxFailures
	for i, day := range []string{day2, day3, day4} {
		e.runDay(e.runner(), tm, day)
		s := e.lastScan("t1", "PRJ", "a")
		if s.FailedAttempts != i+1 || e.judgeCalls(s.ID) != i+1 {
			t.Fatalf("%s: scan = %+v, %d judge calls; want %d failures and calls", day, s, e.judgeCalls(s.ID), i+1)
		}
		last := i == MaxFailures-1
		want := store.ScanRunning
		if last {
			want = store.ScanCompleted
		}
		if got := e.dayOutcome("t1", day); s.Status != want || (got == store.DayModelFailed) == last {
			t.Fatalf("%s: scan %s, day %s; want %s, a model failure %v", day, s.Status, got, want, !last)
		}
		if rows := e.fileRows("f01.go"); len(rows) != 1 || rows[0].ResolvedAt != nil || rows[0].ResolvedReason != nil {
			t.Fatalf("%s: rows = %+v, want the finding alone, open", day, rows)
		}
	}
	if n := e.model.calls(scan.SchemaName); n != 2 {
		t.Errorf("scan calls = %d, want one a scan", n)
	}
}

// The failures of judging what the scan found do not count against the recheck
// once that judging got through: its own first failure does not complete the
// scan.
func TestRecheckOwnFailures(t *testing.T) {
	e := newEnv(t, 20)
	tm := missedOn(e, 1, "f01.go")
	e.commit(e.repoOf("PRJ", "a"), "f02.go", vulnFile("f02"))
	e.model.failJudges = MaxFailures - 1
	for i, day := range []string{day2, day3} {
		e.runDay(e.runner(), tm, day)
		if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning || s.FailedAttempts != i+1 {
			t.Fatalf("%s: scan = %+v, want it running after %d failures", day, s, i+1)
		}
	}

	var asked [][]string
	r := e.runner()
	r.judge = func(ctx context.Context, deps scan.JudgeDeps, req scan.JudgeRequest) scan.JudgeRun {
		asked = append(asked, candidateFiles(req.Candidates))
		if len(asked) == 2 {
			e.model.failJudges = 1
		}
		return scan.Judge(ctx, deps, req)
	}
	e.runDay(r, tm, day4)
	if want := [][]string{{"f02.go"}, {"f01.go"}}; !reflect.DeepEqual(asked, want) {
		t.Fatalf("asked about %v, want %v", asked, want)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning || s.FailedAttempts != 1 {
		t.Errorf("scan = %+v, want it running after one failure", s)
	}
	if got := e.dayOutcome("t1", day4); got != store.DayModelFailed {
		t.Errorf("day 4 = %s, want a model failure", got)
	}
}

// A mute on a repeat settles the flaw: its judged row stays critical and open,
// and is not asked about.
func TestRecheckMutedRepeat(t *testing.T) {
	const file = "f01.go"
	e := newEnv(t, 20)
	e.model.critical = true
	repo := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	e.commit(repo, file, "// one\n"+vulnFile("f01"))
	e.runDay(e.runner(), tm, day2)
	before := e.fileRows(file)
	if len(before) != 2 || before[0].Status != store.FindingCritical || before[1].RepeatOf == nil ||
		*before[1].RepeatOf != before[0].ID {
		t.Fatalf("rows after day 2 = %+v, want a critical finding and its repeat", before)
	}
	if _, created, err := store.InsertMute(t.Context(), e.db, before[1].ID, 17, 7, "alice", store.MuteFalsePositive, "", e.clock.Now()); err != nil || !created {
		t.Fatalf("InsertMute = %v, %v", created, err)
	}
	before = e.fileRows(file)

	e.commit(repo, file, "// one\n// two\n"+vulnFile("f01"))
	e.model.blind = []string{file}
	e.runDay(e.clearing(), tm, day3)
	third := e.lastScan("t1", "PRJ", "a")
	if third.Status != store.ScanCompleted || third.ChunksScanned != 1 || e.judgeCalls(third.ID) != 0 {
		t.Errorf("scan 3 = %+v, %d judge calls; want the file read and none", third, e.judgeCalls(third.ID))
	}
	if rows := e.fileRows(file); !reflect.DeepEqual(rows, before) {
		t.Errorf("rows = %+v, want them untouched: %+v", rows, before)
	}
}

// A day that failed within the recheck goes on with what was not answered,
// whether the answer before held its finding or cleared it.
func TestRecheckResumed(t *testing.T) {
	for name, clear := range map[string]bool{"held": false, "cleared": true} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 20)
			tm := missedOn(e, 2, "f01.go", "f02.go")
			// asked are the files of each run's candidates. A run shows its first
			// one only; the second run's call fails.
			var asked [][]string
			r := e.runner()
			if clear {
				r = e.clearing()
			}
			oneByOne := func(ctx context.Context, deps scan.JudgeDeps, req scan.JudgeRequest) scan.JudgeRun {
				asked = append(asked, candidateFiles(req.Candidates))
				if len(asked) == 2 {
					e.model.failJudges = 1
				}
				rest := req.Candidates[1:]
				req.Candidates = req.Candidates[:1]
				run := scan.Judge(ctx, deps, req)
				for _, c := range rest {
					run.Judged = append(run.Judged, scan.JudgedCandidate{Candidate: c})
					run.NotShown = append(run.NotShown, c.ID)
				}
				return run
			}
			r.judge = oneByOne
			e.runDay(r, tm, day2)
			s := e.lastScan("t1", "PRJ", "a")
			if got := e.dayOutcome("t1", day2); got != store.DayModelFailed || s.Status != store.ScanRunning {
				t.Fatalf("day 2 = %s, scan %+v; want a model failure, the scan running", got, s)
			}
			e.runDay(r, tm, day3)
			if s = e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted || e.judgeCalls(s.ID) != 3 {
				t.Errorf("scan = %+v, %d judge calls; want it completed after three", s, e.judgeCalls(s.ID))
			}
			if want := [][]string{{"f01.go", "f02.go"}, {"f02.go"}, {"f02.go"}}; !reflect.DeepEqual(asked, want) {
				t.Errorf("asked about %v, want %v", asked, want)
			}
			for _, file := range []string{"f01.go", "f02.go"} {
				rows := e.fileRows(file)
				if resolved := rows[0].ResolvedAt != nil; resolved != clear || !clear && len(rows) != 2 {
					t.Errorf("%s: rows = %+v, want one answer stored, resolved %v", file, rows, clear)
				}
			}
		})
	}
}

// Neither the day's calls nor its money, used up when the scan ends, hold the
// recheck back, and it takes none of the day's calls.
func TestRecheckPastCaps(t *testing.T) {
	for name, setup := range map[string]func(*env){
		"calls": func(e *env) { e.scan.MaxCallsPerDay = 1 },
		"money": func(e *env) {
			e.scan.MaxNanoUSDPerDay = usd
			e.model.setPrice(scan.SchemaName, usd)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 20)
			tm := missedOn(e, 1, "f01.go")
			setup(e)
			e.runDay(e.runner(), tm, day2)
			s := e.lastScan("t1", "PRJ", "a")
			if s.Status != store.ScanCompleted || e.judgeCalls(s.ID) != 1 || len(e.fileRows("f01.go")) != 2 {
				t.Errorf("scan = %+v, %d judge calls, rows %+v; want it completed, the finding held", s,
					e.judgeCalls(s.ID), e.fileRows("f01.go"))
			}
			if n := e.budgetUsed("t1", day2); n != 1 {
				t.Errorf("budget calls = %d, want the scan's one", n)
			}
		})
	}
}

// A finding read again in an unchanged file costs no judge call.
func TestRecheckUnchangedFile(t *testing.T) {
	e := newEnv(t, 20)
	tm := missedOn(e, 2)
	e.model.blind = []string{"f01.go"}
	e.forgetFile("f01.go")
	e.commit(e.repoOf("PRJ", "a"), "f02.go", vulnFile("f02")+"// moves the head\n")
	e.runDay(e.clearing(), tm, day2)
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted || s.ChunksScanned != 2 || e.judgeCalls(s.ID) != 0 {
		t.Errorf("scan 2 = %+v, %d judge calls; want both files read and none", s, e.judgeCalls(s.ID))
	}
	if rows := e.fileRows("f01.go"); len(rows) != 1 || rows[0].ResolvedAt != nil {
		t.Errorf("rows = %+v, want the finding open", rows)
	}
}

// What no judge call has room for stays open, unasked, and the scan completes.
func TestRecheckLeftUnfit(t *testing.T) {
	e := newEnv(t, 20)
	tm := missedOn(e, 2, "f01.go", "f02.go")
	r := e.runner()
	logs := logTo(r)
	runs := 0
	r.judge = func(_ context.Context, _ scan.JudgeDeps, req scan.JudgeRequest) scan.JudgeRun {
		runs++
		var run scan.JudgeRun
		for _, c := range req.Candidates {
			run.Judged = append(run.Judged, scan.JudgedCandidate{Candidate: c})
			run.NotShown = append(run.NotShown, c.ID)
		}
		return run
	}
	e.runDay(r, tm, day2)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted || runs != 2 {
		t.Errorf("scan 2 = %+v after %d runs, want it completed, each file in front once", s, runs)
	}
	if len(linesOf(logs, "recheck_left_unfit")) != 1 || len(linesOf(logs, "judge_left_unfit")) != 0 {
		t.Errorf("logs = %s\nwant recheck_left_unfit once", logs)
	}
	for _, file := range []string{"f01.go", "f02.go"} {
		if rows := e.fileRows(file); len(rows) != 1 || rows[0].ResolvedAt != nil {
			t.Errorf("%s: rows = %+v, want the finding alone, open", file, rows)
		}
	}
}

// Called on its own: a finding of which nothing stands, or whose file cannot
// be shown, is not asked about; a file that cannot be read is a failure at the
// cursor.
func TestRecheckRead(t *testing.T) {
	e := newEnv(t, 20)
	tm := missedOn(e, 1, "f01.go")
	// The scan is left running at its end, its clone there.
	e.model.failJudges = 1
	e.runDay(e.runner(), tm, day2)
	s := e.lastScan("t1", "PRJ", "a")
	tree, err := e.git.Open(t.Context(), gitrepo.Repo{Team: "t1", Project: "PRJ", Slug: "a"}, s.CommitID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tree.Close() }()
	w := &dayWork{r: e.runner(), team: tm, day: day3}
	w.r.judge = func(context.Context, scan.JudgeDeps, scan.JudgeRequest) scan.JudgeRun {
		t.Error("the judge was asked")
		return scan.JudgeRun{}
	}
	sr := &scanRun{scan: s, tree: tree}
	moved, gone := e.fileRows("f01.go")[0], e.fileRows("f01.go")[0]
	moved.Evidence, gone.File = []string{"not in the file"}, "gone.go"
	if _, err := chunk.SourceReader(tree)(t.Context(), gone.File); !notShown(err) {
		t.Fatalf("reading %s = %v, want it not shown", gone.File, err)
	}
	if ended, err := w.recheck(waittest.Context(t), sr, []store.Finding{moved, gone}); ended || err != nil {
		t.Errorf("recheck = %v, %v; want nothing to do", ended, err)
	}

	failed := s.FailedAttempts
	if err := tree.Close(); err != nil {
		t.Fatal(err)
	}
	if ended, err := w.recheck(waittest.Context(t), sr, e.fileRows("f01.go")); ended || err == nil {
		t.Errorf("recheck on a closed tree = %v, %v; want the read's error", ended, err)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning || s.FailedAttempts != failed+1 {
		t.Errorf("scan = %+v, want running with one failure more", s)
	}
}
