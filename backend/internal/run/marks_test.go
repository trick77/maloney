package run

import (
	"slices"
	"testing"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

const marksFile = "api/orders.go"

// lineFinding is a finding in marksFile quoting the lines given.
func lineFinding(evidence ...string) scan.Finding {
	return scan.Finding{File: marksFile, Line: 1, EndLine: 1, Category: "injection", Headline: "SQL built from input",
		Explanation: "input is concatenated", Attack: "any input", Evidence: evidence}
}

// judgedScan stores an ended scan of OPS/a with one finding quoting line,
// judged status; returns the finding's row id.
func (e *env) judgedScan(line, status, day string) int64 {
	e.t.Helper()
	ctx := e.t.Context()
	id, err := store.InsertScan(ctx, e.db, store.NewScan{TeamSlug: "t1", Project: "OPS", Repo: "a", Branch: "main",
		CommitID: "c-" + day, OrderHash: "h", FilesTotal: 1}, e.clock.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	site := store.FindingSite{ScanID: id, TeamSlug: "t1", Project: "OPS", Repo: "a", Day: day}
	ids, err := store.InsertAnswer(ctx, e.db, site, scan.Answer{Kept: []scan.Finding{lineFinding(line)}})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := store.SetVerdicts(ctx, e.db, []store.Verdict{{FindingID: ids.Kept[0], Status: status, Reason: "r"}}); err != nil {
		e.t.Fatal(err)
	}
	if err := store.EndScan(ctx, e.db, id, store.ScanCompleted, "", e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}
	return ids.Kept[0]
}

// runningScan stores a running scan of OPS/a.
func (e *env) runningScan() *store.Scan {
	e.t.Helper()
	id, err := store.InsertScan(e.t.Context(), e.db, store.NewScan{TeamSlug: "t1", Project: "OPS", Repo: "a",
		Branch: "main", CommitID: "c3", OrderHash: "h", FilesTotal: 1}, e.clock.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	s, err := store.GetScan(e.t.Context(), e.db, id)
	if err != nil || s == nil {
		e.t.Fatalf("GetScan(%d) = %v, %v", id, s, err)
	}
	return s
}

// A new finding quoting a line of a dropped row and a line of a critical row
// is a repeat of the critical one, older or not, and is reported.
func TestRepeatPrefersCritical(t *testing.T) {
	for _, c := range []struct {
		name          string
		first, second string
	}{
		{"dropped first", store.FindingJudgedDropped, store.FindingCritical},
		{"not critical first", store.FindingNotCritical, store.FindingCritical},
		{"critical first", store.FindingCritical, store.FindingJudgedDropped},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, 10)
			o1 := e.judgedScan("q := \"SELECT \" + id", c.first, day1)
			o2 := e.judgedScan("db.Query(q)", c.second, day2)
			critical := o1
			if c.second == store.FindingCritical {
				critical = o2
			}
			s := e.runningScan()
			w := &dayWork{r: e.runner(), team: team("t1"), day: day3}
			found := lineFinding("q := \"SELECT \" + id", "db.Query(q)")

			marks, err := w.marks(t.Context(), s, []scan.Finding{found})
			if err != nil {
				t.Fatal(err)
			}
			if got := marks.RepeatOf[0]; got != critical || len(marks.Muted) != 0 {
				t.Fatalf("marks = %+v, want a repeat of %d", marks, critical)
			}
			id := s.ID
			call := store.CallOf(store.CallSite{TeamSlug: "t1", Project: "OPS", Repo: "a", ScanID: &id, Day: day3,
				Kind: store.CallScan}, llm.OutcomeOK, llm.CallCost{})
			ids, err := store.CommitChunk(t.Context(), e.db, store.ChunkWrite{
				Site: store.FindingSite{ScanID: id, TeamSlug: "t1", Project: "OPS", Repo: "a", Day: day3},
				Call: call, Answer: scan.Answer{Kept: []scan.Finding{found}}, Marks: marks}, e.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.UnreportedCritical(t.Context(), e.db, "t1", "OPS", "a", s.CommitID)
			if err != nil || !slices.ContainsFunc(got, func(f store.Finding) bool { return f.ID == ids.Kept[0] }) {
				t.Errorf("to report = %+v, %v; want the repeat %d", got, err, ids.Kept[0])
			}
		})
	}
}

// Among rows of one status the oldest is repeated; an unjudged row of this
// scan ranks below a critical row and above a not critical one.
func TestRepeatTarget(t *testing.T) {
	statusOf := map[int64]string{
		1: store.FindingJudgedDropped, 2: store.FindingNotCritical, 3: store.FindingNotCritical,
		4: store.FindingUnjudged, 5: store.FindingCritical, 6: store.FindingCritical,
	}
	for _, c := range []struct {
		ids  []int64
		want int64
	}{
		{[]int64{1, 2, 3}, 2},
		{[]int64{1, 3, 4}, 4},
		{[]int64{1, 2, 4, 6, 5}, 5},
		{[]int64{1}, 1},
	} {
		if got := repeatTarget(c.ids, statusOf); got != c.want {
			t.Errorf("repeatTarget(%v) = %d, want %d", c.ids, got, c.want)
		}
	}
}

// A finding overlapping a mute and a critical row stays muted: the mute, of
// either kind, holds whatever else it repeats.
func TestMuteWinsOverCriticalRepeat(t *testing.T) {
	for _, kind := range []string{store.MuteFalsePositive, store.MuteAcceptedRisk} {
		t.Run(kind, func(t *testing.T) { muteWinsOverCriticalRepeat(t, kind) })
	}
}

func muteWinsOverCriticalRepeat(t *testing.T, kind string) {
	e := newEnv(t, 10)
	muted := e.judgedScan("q := \"SELECT \" + id", store.FindingCritical, day1)
	if _, _, err := store.InsertMute(t.Context(), e.db, muted, 17, 1, "alice", kind, "why", e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	e.judgedScan("db.Query(q)", store.FindingCritical, day2)
	s := e.runningScan()
	w := &dayWork{r: e.runner(), team: team("t1"), day: day3}

	marks, err := w.marks(t.Context(), s, []scan.Finding{lineFinding("q := \"SELECT \" + id", "db.Query(q)")})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(marks.Muted, []int{0}) || len(marks.RepeatOf) != 0 {
		t.Errorf("marks = %+v, want the finding muted", marks)
	}
}
