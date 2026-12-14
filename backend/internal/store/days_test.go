package store

import (
	"errors"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/llm"
)

var t0 = time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)

func TestDays(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	d, created, err := ClaimDay(ctx, db, "a", "2026-12-14", t0)
	if err != nil || !created || !d.ClaimedAt.Equal(t0) || d.FinishedAt != nil || d.ScanID != nil {
		t.Fatalf("first claim = %+v, %v, %v", d, created, err)
	}
	d, created, err = ClaimDay(ctx, db, "a", "2026-12-14", t0.Add(time.Hour))
	if err != nil || created || !d.ClaimedAt.Equal(t0) {
		t.Errorf("second claim = %+v, %v, %v; want the first, not created", d, created, err)
	}
	if got, err := GetDay(ctx, db, "a", "2026-12-15"); got != nil || err != nil {
		t.Errorf("unclaimed day = %+v, %v", got, err)
	}
	if err := SetDayScan(ctx, db, "a", "2026-12-14", 7); err != nil {
		t.Fatal(err)
	}
	if err := SetDayScan(ctx, db, "a", "2026-12-15", 7); !errors.Is(err, ErrNotFound) {
		t.Errorf("scan on an unclaimed day: %v", err)
	}
	done, err := FinishDay(ctx, db, "a", "2026-12-14", DayBudgetSpent, t0.Add(2*time.Hour))
	if err != nil || !done {
		t.Fatalf("finish = %v, %v", done, err)
	}
	if done, err := FinishDay(ctx, db, "a", "2026-12-14", DayFailed, t0.Add(3*time.Hour)); err != nil || done {
		t.Errorf("second finish = %v, %v; want kept", done, err)
	}
	if _, err := FinishDay(ctx, db, "a", "2026-12-15", DayFailed, t0); err == nil {
		t.Error("finishing an unclaimed day succeeded")
	}
	d2, err := GetDay(ctx, db, "a", "2026-12-14")
	if err != nil || *d2.Outcome != DayBudgetSpent || !d2.FinishedAt.Equal(t0.Add(2*time.Hour)) || *d2.ScanID != 7 {
		t.Errorf("day = %+v, %v", d2, err)
	}
}

func TestBudget(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	for _, c := range []struct {
		kind    string
		outcome llm.Outcome
	}{{CallProfile, llm.OutcomeOK}, {CallScan, llm.OutcomeOK}, {CallScan, llm.OutcomeTimedOut}, {CallJudge, llm.OutcomeOK}} {
		s := site
		s.Kind = c.kind
		if _, err := InsertCall(ctx, db, CallOf(s, c.outcome, llm.CallCost{})); err != nil {
			t.Fatal(err)
		}
	}
	other := site
	other.Kind, other.TeamSlug = CallScan, "b"
	if _, err := InsertCall(ctx, db, CallOf(other, llm.OutcomeOK, llm.CallCost{})); err != nil {
		t.Fatal(err)
	}
	other.TeamSlug, other.Day = "a", "2026-12-13"
	if _, err := InsertCall(ctx, db, CallOf(other, llm.OutcomeOK, llm.CallCost{})); err != nil {
		t.Fatal(err)
	}
	if n, err := BudgetCallsUsed(ctx, db, "a", "2026-12-14"); err != nil || n != 3 {
		t.Errorf("used = %d, %v; want profile + 2 scans, the timed-out one too", n, err)
	}
	if n, err := RemainingBudget(ctx, db, "a", "2026-12-14", 5); err != nil || n != 2 {
		t.Errorf("remaining = %d, %v", n, err)
	}
	if n, err := RemainingBudget(ctx, db, "a", "2026-12-14", 2); err != nil || n != 0 {
		t.Errorf("overspent remaining = %d, %v; want 0", n, err)
	}
}
