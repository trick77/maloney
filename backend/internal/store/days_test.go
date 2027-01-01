package store

import (
	"errors"
	"slices"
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
	}{{CallProfile, llm.OutcomeOK}, {CallScan, llm.OutcomeOK}, {CallScan, llm.OutcomeTimedOut}, {CallJudge, llm.OutcomeOK},
		{CallFix, llm.OutcomeOK}} {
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

// A day's spend sums every priced call of the team's day, judge and failed
// calls included; unpriced calls add nothing but are counted, Unpriced only
// those answered (a call with no answer has no cost to miss); another day's
// or team's do not count.
func TestDaySpent(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	price := func(n int64) llm.CallCost { return llm.CallCost{Answered: true, Profile: "p", NanoUSD: &n} }
	if s, err := DaySpent(ctx, db, "a", "2026-12-14"); err != nil || s != (DaySpend{}) {
		t.Errorf("empty day = %+v, %v", s, err)
	}
	site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	for _, c := range []struct {
		kind    string
		outcome llm.Outcome
		cost    llm.CallCost
	}{
		{CallProfile, llm.OutcomeOK, price(100)},
		{CallScan, llm.OutcomeOK, price(2_000)},
		{CallScan, llm.OutcomeTimedOut, price(30)},
		{CallJudge, llm.OutcomeOK, price(400)},
		{CallJudge, llm.OutcomeOK, llm.CallCost{Answered: true, Profile: "p"}},
		{CallScan, llm.OutcomeError, llm.CallCost{Profile: "p"}},
		{CallFix, llm.OutcomeOK, price(5)},
	} {
		s := site
		s.Kind = c.kind
		if _, err := InsertCall(ctx, db, CallOf(s, c.outcome, c.cost)); err != nil {
			t.Fatal(err)
		}
	}
	other := site
	other.Kind, other.TeamSlug = CallScan, "b"
	if _, err := InsertCall(ctx, db, CallOf(other, llm.OutcomeOK, price(1_000_000))); err != nil {
		t.Fatal(err)
	}
	other.TeamSlug, other.Day = "a", "2026-12-13"
	if _, err := InsertCall(ctx, db, CallOf(other, llm.OutcomeOK, price(1_000_000))); err != nil {
		t.Fatal(err)
	}
	want := DaySpend{NanoUSD: 2_535, Calls: 7, Priced: 5, Unpriced: 1}
	if s, err := DaySpent(ctx, db, "a", "2026-12-14"); err != nil || s != want {
		t.Errorf("spend = %+v, %v; want %+v", s, err, want)
	}
}

// A day's repos: those with a call that day, any kind, the day's scan's
// repo and those a report PR was opened for in the day, each once; another
// day's or team's do not count.
func TestDayRepos(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	const day = "2026-12-14"
	if _, _, err := ClaimDay(ctx, db, "a", day, t0); err != nil {
		t.Fatal(err)
	}
	if got, err := DayRepos(ctx, db, "a", day); err != nil || len(got) != 0 {
		t.Fatalf("fresh day = %v, %v", got, err)
	}
	for _, s := range []CallSite{
		{TeamSlug: "a", Project: "P", Repo: "r", Day: day, Kind: CallProfile},
		{TeamSlug: "a", Project: "P", Repo: "r", Day: day, Kind: CallScan},
		{TeamSlug: "a", Project: "P", Repo: "j", Day: day, Kind: CallJudge},
		{TeamSlug: "a", Project: "P", Repo: "old", Day: "2026-12-13", Kind: CallScan},
		{TeamSlug: "b", Project: "P", Repo: "other", Day: day, Kind: CallScan},
	} {
		if _, err := InsertCall(ctx, db, CallOf(s, llm.OutcomeOK, llm.CallCost{})); err != nil {
			t.Fatal(err)
		}
	}
	id, err := InsertScan(ctx, db, newScan("a", "quiet", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetDayScan(ctx, db, "a", day, id); err != nil {
		t.Fatal(err)
	}
	// Report PRs: opened in the day counts; one still opening, one opened
	// before the day's claim, one in the next day or another team's do not.
	next := t0.Add(24 * time.Hour)
	if _, _, err := ClaimDay(ctx, db, "a", "2026-12-15", next); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		team, repo string
		at         time.Time
		opened     bool
	}{
		{"a", "pr", t0, true},
		{"a", "opening", t0.Add(time.Hour), false},
		{"a", "early", t0.Add(-time.Second), true},
		{"a", "later", next.Add(time.Hour), true},
		{"b", "theirs", t0.Add(time.Hour), true},
	} {
		row, err := InsertPR(ctx, db, NewPR{TeamSlug: p.team, Project: "P", Repo: p.repo, Branch: "b", CommitID: "c"}, p.at)
		if err != nil {
			t.Fatal(err)
		}
		if p.opened {
			if err := SetPROpened(ctx, db, row, int(row), p.at); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := DayRepos(ctx, db, "a", day)
	if err != nil {
		t.Fatal(err)
	}
	var repos []string
	for _, r := range got {
		repos = append(repos, r.Project+"/"+r.Repo)
	}
	slices.Sort(repos)
	if want := []string{"P/j", "P/pr", "P/quiet", "P/r"}; !slices.Equal(repos, want) {
		t.Errorf("day repos = %v, want %v", repos, want)
	}
}
