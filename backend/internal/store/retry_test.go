package store

import (
	"errors"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/chunk"
)

func TestReportSettledAndRetry(t *testing.T) {
	db, scanID, crit := reportFixture(t)
	ctx := t.Context()
	if err := MarkScanReported(ctx, db, scanID, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("mark a running scan: %v", err)
	}
	if err := EndScan(ctx, db, scanID, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	unreported := func() []int64 {
		t.Helper()
		ss, err := UnreportedScans(ctx, db, "a")
		if err != nil {
			t.Fatal(err)
		}
		var ids []int64
		for _, s := range ss {
			ids = append(ids, s.ID)
		}
		return ids
	}
	if got := unreported(); len(got) != 1 || got[0] != scanID {
		t.Fatalf("unreported = %v, want [%d]", got, scanID)
	}
	settled := func() bool {
		t.Helper()
		ok, err := ReportSettled(ctx, db, "a", "P", "r", nextCommit)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if settled() {
		t.Error("settled with two critical findings never posted")
	}

	// One posted: not yet.
	pr, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkReported(ctx, db, crit[0], pr, 11, t0); err != nil {
		t.Fatal(err)
	}
	if settled() {
		t.Error("settled with one critical finding never posted")
	}
	// Both posted, then the PR declined: the findings are handed back, but
	// were posted once, so the report counts as settled.
	if err := MarkReported(ctx, db, crit[1], pr, 12, t0); err != nil {
		t.Fatal(err)
	}
	if err := SetPRState(ctx, db, pr, PRDeclined, t0); err != nil {
		t.Fatal(err)
	}
	if !settled() {
		t.Error("not settled after every finding was posted")
	}
	if err := MarkScanReported(ctx, db, scanID, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := unreported(); len(got) != 0 {
		t.Errorf("unreported after the mark = %v", got)
	}
	s := mustScan(t)(GetScan(ctx, db, scanID))
	if s.ReportedAt == nil || !s.ReportedAt.Equal(t0.Add(time.Minute)) {
		t.Errorf("reported_at = %v", s.ReportedAt)
	}

	// Only the newest completed scan of a repo is retried.
	older, err := InsertScan(ctx, db, newScan("a", "q", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := EndScan(ctx, db, older, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	newer, err := InsertScan(ctx, db, newScan("a", "q", "c2"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if got := unreported(); len(got) != 1 || got[0] != older {
		t.Errorf("unreported with q's newer scan running = %v, want [%d]", got, older)
	}
	if err := EndScan(ctx, db, newer, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	if got := unreported(); len(got) != 1 || got[0] != newer {
		t.Errorf("unreported = %v, want only the newer [%d]", got, newer)
	}
}

func TestAdvanceCursor(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	id, err := InsertScan(ctx, db, newScan("a", "r", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FailChunk(ctx, db, id, nil, t0); err != nil {
		t.Fatal(err)
	}
	if err := AdvanceCursor(ctx, db, id, Advance{Next: chunk.Cursor{Index: 2, Line: 1}, Scanned: 1, Skipped: 1},
		t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	s := mustScan(t)(GetScan(ctx, db, id))
	if s.NextIndex != 2 || s.NextLine != 1 || s.FilesScanned != 1 || s.FilesSkipped != 1 || s.FailedAttempts != 0 ||
		s.ChunksScanned != 0 || !s.UpdatedAt.Equal(t0.Add(time.Minute)) {
		t.Errorf("after advance = %+v; an advance counts no chunk", s)
	}
	if err := AdvanceCursor(ctx, db, id, Advance{Done: true, Skipped: 1}, t0); err != nil {
		t.Fatal(err)
	}
	s = mustScan(t)(GetScan(ctx, db, id))
	if s.NextIndex != s.FilesTotal || s.NextLine != 0 || s.FilesScanned+s.FilesSkipped != s.FilesTotal {
		t.Errorf("after the last advance = %+v", s)
	}
	if n, err := BudgetCallsUsed(ctx, db, "a", "2026-12-14"); err != nil || n != 0 {
		t.Errorf("calls = %d, %v; an advance writes none", n, err)
	}
	if err := EndScan(ctx, db, id, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	if err := AdvanceCursor(ctx, db, id, Advance{}, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("advance an ended scan: %v", err)
	}
}

func TestFinishDaysBefore(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	for _, day := range []string{"2026-12-12", "2026-12-13", "2026-12-14"} {
		if _, _, err := ClaimDay(ctx, db, "a", day, t0); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := ClaimDay(ctx, db, "b", "2026-12-13", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := FinishDay(ctx, db, "a", "2026-12-12", DayBudgetSpent, t0); err != nil {
		t.Fatal(err)
	}
	n, err := FinishDaysBefore(ctx, db, "a", "2026-12-14", DayInterrupted, t0.Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("finished = %d, %v; want the one open older day", n, err)
	}
	want := map[string]string{"2026-12-12": DayBudgetSpent, "2026-12-13": DayInterrupted, "2026-12-14": ""}
	for day, outcome := range want {
		d, err := GetDay(ctx, db, "a", day)
		if err != nil || d == nil {
			t.Fatal(day, err)
		}
		got := ""
		if d.Outcome != nil {
			got = *d.Outcome
		}
		if got != outcome || (outcome == "") != (d.FinishedAt == nil) {
			t.Errorf("%s = %q finished %v, want %q", day, got, d.FinishedAt, outcome)
		}
	}
	if d, err := GetDay(ctx, db, "b", "2026-12-13"); err != nil || d.FinishedAt != nil {
		t.Errorf("another team's day = %+v, %v; want open", d, err)
	}
}
