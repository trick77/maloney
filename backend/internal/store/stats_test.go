package store

import (
	"database/sql"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/scan"
)

// The window the tests read: a row at t0 is just inside, one at statsBefore
// just outside.
var (
	statsWindow = StatsWindow{Since: t0, SinceDay: "2026-12-14"}
	statsBefore = t0.Add(-time.Second)
)

func ptr[T any](v T) *T { return &v }

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// statsCall inserts c, team a on P/r unless it says otherwise, made at.
func statsCall(t *testing.T, db *sql.DB, at time.Time, c Call) {
	t.Helper()
	if c.TeamSlug == "" {
		c.TeamSlug = "a"
	}
	if c.Project == "" {
		c.Project = "P"
	}
	if c.Repo == "" {
		c.Repo = "r"
	}
	if c.Day == "" {
		c.Day = "2026-12-14"
	}
	if c.Kind == "" {
		c.Kind = CallScan
	}
	if c.Outcome == "" {
		c.Outcome = "ok"
	}
	id, err := InsertCall(t.Context(), db, c)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `UPDATE calls SET created_at = ? WHERE id = ?`, formatTime(at), id)
}

// statsScan runs a scan of the repo to its end at finished.
func statsScan(t *testing.T, db *sql.DB, team, repo, status, reason string, finished time.Time) int64 {
	t.Helper()
	id, err := InsertScan(t.Context(), db, newScan(team, repo, "c"), finished.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := AdvanceCursor(t.Context(), db, id, Advance{Done: true, Scanned: 2, Skipped: 1}, finished); err != nil {
		t.Fatal(err)
	}
	if err := EndScan(t.Context(), db, id, status, reason, finished); err != nil {
		t.Fatal(err)
	}
	return id
}

// statsFinding inserts a finding created at, brought to status, and returns
// its id.
func statsFinding(t *testing.T, db *sql.DB, team, category, status string, at time.Time) int64 {
	t.Helper()
	ids, err := InsertAnswer(t.Context(), db, FindingSite{ScanID: 1, TeamSlug: team, Project: "P", Repo: "r", Day: "2026-12-14"},
		scan.Answer{Kept: []scan.Finding{idor(category, 1, "x")}})
	if err != nil {
		t.Fatal(err)
	}
	id := ids.Kept[0]
	switch status {
	case FindingUnjudged:
	case FindingMuted:
		if _, _, err := InsertMute(t.Context(), db, id, 17, id, "x", MuteFalsePositive, "", at); err != nil {
			t.Fatal(err)
		}
	default:
		if err := SetVerdicts(t.Context(), db, []Verdict{{FindingID: id, Status: status, Reason: "critical"}}); err != nil {
			t.Fatal(err)
		}
	}
	exec(t, db, `UPDATE findings SET created_at = ? WHERE id = ?`, formatTime(at), id)
	return id
}

func TestFindingStats(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	report := func(id int64, at time.Time) {
		t.Helper()
		if err := MarkReported(ctx, db, id, 1, id, at); err != nil {
			t.Fatal(err)
		}
	}
	report(statsFinding(t, db, "a", "xss", FindingCritical, t0), t0)
	// Created inside, reported outside: no Reported.
	report(statsFinding(t, db, "a", "xss", FindingCritical, t0), statsBefore)
	statsFinding(t, db, "a", "ssrf", FindingCritical, t0.Add(time.Hour))
	statsFinding(t, db, "a", "idor", FindingCritical, t0.Add(time.Hour))
	statsFinding(t, db, "a", "idor", FindingUnjudged, t0)
	report(statsFinding(t, db, "a", "idor", FindingMuted, t0), t0.Add(time.Hour))
	// Created outside, reported and muted inside: only Reported.
	report(statsFinding(t, db, "a", "idor", FindingMuted, statsBefore), t0)
	statsFinding(t, db, "a", "idor", FindingCritical, statsBefore)
	accepted := statsFinding(t, db, "a", "ssrf", FindingCritical, statsBefore)
	report(accepted, t0)
	if _, _, err := InsertMute(ctx, db, accepted, 17, accepted, "x", MuteAcceptedRisk, "why", t0); err != nil {
		t.Fatal(err)
	}
	report(statsFinding(t, db, "b", "idor", FindingCritical, t0), t0)

	got, err := FindingStats(ctx, db, "a", statsWindow)
	if err != nil {
		t.Fatal(err)
	}
	want := FindingFigures{
		ByStatus: map[string]int{FindingDroppedValidation: 0, FindingRepeat: 0, FindingUnjudged: 1,
			FindingJudgedDropped: 0, FindingNotCritical: 0, FindingCritical: 4, FindingMuted: 1},
		Reported: 4, ReportedMuted: 2, ReportedAccepted: 1,
		Categories: []CategoryCount{{"xss", 2}, {"idor", 1}, {"ssrf", 1}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

// only keeps P's repo of that name.
func only(name string) RepoFilter {
	return func(project, repo string) bool { return project == "P" && repo == name }
}

func TestPRStats(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	type step struct {
		state string
		at    time.Time
	}
	forgeID := 0
	pr := func(team, repo string, steps ...step) {
		t.Helper()
		p := newPR(team)
		p.Repo = repo
		id, err := InsertPR(ctx, db, p, steps[0].at)
		if err != nil {
			t.Fatal(err)
		}
		opened := false
		for _, s := range steps {
			switch {
			case s.state == PROpening:
			case s.state == PROpen && !opened:
				forgeID++
				opened = true
				err = SetPROpened(ctx, db, id, forgeID, s.at)
			default:
				err = SetPRState(ctx, db, id, s.state, s.at)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	day := 24 * time.Hour
	// Declined and reopened twice, once outside the window, then merged: 10
	// days from the first open.
	pr("a", "reopened", step{PROpen, t0.Add(-9 * day)}, step{PRDeclined, t0.Add(-8 * day)}, step{PROpen, statsBefore},
		step{PRDeclined, t0}, step{PROpen, t0}, step{PRMerged, t0.Add(day)})
	pr("a", "declined", step{PROpen, t0}, step{PRDeclined, t0.Add(time.Hour)})
	pr("a", "edge", step{PROpen, t0.Add(-day)}, step{PRDeclined, t0})
	pr("a", "before", step{PROpen, t0.Add(-2 * day)}, step{PRMerged, statsBefore})
	pr("a", "deleted", step{PROpen, t0.Add(-day)}, step{PRDeleted, t0.Add(time.Hour)})
	pr("a", "restored", step{PROpen, t0.Add(-day)}, step{PRDeleted, t0}, step{PROpen, t0.Add(time.Hour)})
	pr("a", "open", step{PROpen, t0.Add(-20 * day)})
	pr("a", "opening", step{PROpening, t0.Add(-30 * day)})
	// Closed without ever having been open: merged, not in Closed.
	pr("a", "unopened", step{PROpening, t0}, step{PRMerged, t0.Add(time.Hour)})
	pr("b", "open", step{PROpen, t0.Add(-40 * day)})
	pr("b", "reopened", step{PROpen, t0}, step{PRDeclined, t0}, step{PROpen, t0}, step{PRMerged, t0})

	got, err := PRStats(ctx, db, "a", statsWindow, t0.Add(day), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := PRFigures{Merged: 2, Declined: 2, Open: 3, OldestOpen: ptr(t0.Add(-20 * day)),
		Closed: 3, MedianToClose: ptr(day), Reopens: 1}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stats = %+v (oldest %v, median %v), want %+v", got, got.OldestOpen, got.MedianToClose, want)
	}
	// Of one repo the open PRs only; the closed ones were closed.
	want.Open, want.OldestOpen = 1, ptr(t0.Add(-day))
	if got, err := PRStats(ctx, db, "a", statsWindow, t0.Add(day), only("restored")); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("open in one repo = %+v, %v; want %+v", got, err, want)
	}
	// The reopened one alone: counted from its first open.
	exec(t, db, `DELETE FROM prs WHERE team_slug = 'a' AND repo_slug <> 'reopened'`)
	got, err = PRStats(ctx, db, "a", statsWindow, t0.Add(day), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := (PRFigures{Merged: 1, Closed: 1, MedianToClose: ptr(10 * day), Reopens: 1}); !reflect.DeepEqual(got, want) {
		t.Errorf("reopened alone = %+v, want %+v", got, want)
	}
}

func TestCostStats(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	for _, d := range []struct{ team, day string }{{"a", "2026-12-16"}, {"a", "2026-12-15"}, {"a", "2026-12-14"},
		{"a", "2026-12-13"}, {"b", "2026-12-17"}} {
		if _, _, err := ClaimDay(ctx, db, d.team, d.day, t0); err != nil {
			t.Fatal(err)
		}
	}
	statsCall(t, db, t0, Call{Kind: CallProfile, CostNanoUSD: i64(1)})
	statsCall(t, db, t0, Call{Kind: CallScan, CostNanoUSD: i64(10)})
	statsCall(t, db, t0, Call{Kind: CallScan})
	statsCall(t, db, t0.Add(48*time.Hour), Call{Kind: CallScan, Day: "2026-12-16", CostNanoUSD: i64(100)})
	// The first day's call before the window's instant: in its day, not in the total.
	statsCall(t, db, statsBefore, Call{Kind: CallScan, CostNanoUSD: i64(1000)})
	statsCall(t, db, statsBefore, Call{Kind: CallJudge, Day: "2026-12-13", CostNanoUSD: i64(10000)})
	statsCall(t, db, t0, Call{TeamSlug: "b", CostNanoUSD: i64(100000)})
	statsScan(t, db, "a", "r", ScanCompleted, "", statsBefore)
	statsScan(t, db, "a", "r", ScanCompleted, "", t0)
	statsScan(t, db, "a", "r", ScanAbandoned, EndHeadMoved, t0)
	statsScan(t, db, "b", "r", ScanCompleted, "", t0)

	got, err := CostStats(ctx, db, "a", statsWindow)
	if err != nil {
		t.Fatal(err)
	}
	want := CostFigures{NanoUSD: 111, Calls: 4, UnpricedCalls: 1,
		ByKind:         map[string]int64{CallProfile: 1, CallScan: 110, CallJudge: 0, CallFix: 0},
		UnpricedByKind: map[string]int{CallProfile: 0, CallScan: 1, CallJudge: 0, CallFix: 0},
		Days: []DayCost{{Day: "2026-12-14", NanoUSD: 1011, Calls: 4, UnpricedCalls: 1}, {Day: "2026-12-15"},
			{Day: "2026-12-16", NanoUSD: 100, Calls: 1}},
		CompletedScans: 1}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

func TestTokenStats(t *testing.T) {
	db := openTestDB(t)
	full := Call{InputTokens: i64(100), InputUncachedTokens: i64(10), CacheReadTokens: i64(70), CacheWriteTokens: i64(20),
		OutputTokens: i64(50), ReasoningTokens: i64(30), CostNanoUSD: i64(7)}
	statsCall(t, db, t0, full)
	statsCall(t, db, t0, Call{InputTokens: i64(5), CostNanoUSD: i64(1)})
	statsCall(t, db, t0, Call{InputTokens: i64(1000), OutputTokens: i64(1000)})
	statsCall(t, db, t0, Call{})
	statsCall(t, db, statsBefore, full)
	other := full
	other.TeamSlug = "b"
	statsCall(t, db, t0, other)

	got, err := TokenStats(t.Context(), db, "a", statsWindow)
	if err != nil {
		t.Fatal(err)
	}
	want := TokenFigures{InputUncached: 10, CacheRead: 70, CacheWrite: 20, Input: 1105, Output: 1050, Reasoning: 30,
		PricedNanoUSD: 8, PricedTokens: 155}
	if got != want {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

func TestRepoCosts(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	older := statsScan(t, db, "a", "r", ScanCompleted, "", t0.Add(-48*time.Hour))
	// Started at statsBefore, its first call's second.
	last := statsScan(t, db, "a", "r", ScanCompleted, "", statsBefore.Add(time.Minute))
	otherRepo := statsScan(t, db, "a", "r2", ScanCompleted, "", t0)
	call := func(at time.Time, team, repo string, scanID *int64, profile string, tokens int64, cost *int64) {
		t.Helper()
		statsCall(t, db, at, Call{TeamSlug: team, Repo: repo, ScanID: scanID, Profile: nonEmpty(profile),
			InputTokens: &tokens, OutputTokens: i64(1), CostNanoUSD: cost})
	}
	call(t0, "a", "r", &last, "m1", 10, i64(100))
	call(t0, "a", "r", &last, "m2", 20, i64(300))
	call(t0, "a", "r", &last, "m1", 30, nil)
	call(statsBefore, "a", "r", &last, "m1", 40, i64(1000))
	call(t0, "a", "r", &older, "m3", 50, i64(100))
	call(t0, "a", "r2", &otherRepo, "m2", 60, i64(5))
	statsCall(t, db, t0, Call{Repo: "r3", Outcome: "timed_out"})
	call(statsBefore, "a", "r4", nil, "m1", 70, i64(9))
	// An earlier holder of the scan id, purged since: another repo's call.
	call(t0, "a", "r5", &last, "m2", 80, i64(500))
	// The same, of the repo itself: calls from before the scan started.
	call(statsBefore.Add(-time.Second), "a", "r", &last, "m1", 85, i64(40000))
	call(statsBefore.Add(-time.Second), "a", "r", &last, "m1", 85, nil)
	call(t0, "b", "r", &last, "m1", 90, i64(7000))

	repos, err := RepoCosts(ctx, db, "a", statsWindow)
	if err != nil {
		t.Fatal(err)
	}
	wantRepos := []RepoCost{
		{Project: "P", Repo: "r", NanoUSD: 500, UnpricedCalls: 1, LastScanNanoUSD: 1400, LastScanUnpricedCalls: 1},
		{Project: "P", Repo: "r5", NanoUSD: 500},
		{Project: "P", Repo: "r2", NanoUSD: 5, LastScanNanoUSD: 5},
		{Project: "P", Repo: "r3", UnpricedCalls: 1},
	}
	if !slices.Equal(repos, wantRepos) {
		t.Errorf("repos = %+v, want %+v", repos, wantRepos)
	}
	total, err := CostStats(ctx, db, "a", statsWindow)
	if err != nil {
		t.Fatal(err)
	}
	var sum int64
	for _, r := range repos {
		sum += r.NanoUSD
	}
	if sum != total.NanoUSD {
		t.Errorf("sum by repo = %d, want the total %d", sum, total.NanoUSD)
	}
}

func TestCoverageStats(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	day := 24 * time.Hour
	statsScan(t, db, "a", "old", ScanCompleted, "", statsBefore)
	statsScan(t, db, "a", "r", ScanCompleted, "", t0.Add(-30*day))
	statsScan(t, db, "a", "r", ScanCompleted, "", t0.Add(-5*day))
	statsScan(t, db, "a", "r", ScanCompleted, EndChunkLimit, t0)
	statsScan(t, db, "a", "r", ScanAbandoned, EndTooManyFailures, t0.Add(day))
	statsScan(t, db, "a", "gone", ScanAbandoned, EndRepoGone, statsBefore)
	statsScan(t, db, "a", "capped", ScanCompleted, EndChunkLimit, statsBefore)
	statsScan(t, db, "a", "again", ScanCompleted, "", t0)
	statsScan(t, db, "a", "again", ScanCompleted, "", t0.Add(day))
	for _, s := range []struct {
		team string
		at   time.Time
	}{{"a", t0}, {"a", statsBefore}, {"b", t0}} {
		if _, err := InsertTooLargeScan(ctx, db, NewScan{TeamSlug: s.team, Project: "P", Repo: "big", CommitID: "c"}, s.at); err != nil {
			t.Fatal(err)
		}
	}
	statsScan(t, db, "b", "other", ScanCompleted, EndChunkLimit, t0)
	if _, err := InsertScan(ctx, db, newScan("a", "running", "c"), t0); err != nil {
		t.Fatal(err)
	}

	got, err := CoverageStats(ctx, db, "a", statsWindow, nil)
	if err != nil {
		t.Fatal(err)
	}
	again, r := RepoRef{Project: "P", Repo: "again"}, RepoRef{Project: "P", Repo: "r"}
	want := CoverageFigures{
		Completed:     []RepoRef{again, r},
		EverCompleted: []RepoRef{again, {Project: "P", Repo: "capped"}, {Project: "P", Repo: "old"}, r},
		Rounds:        map[RepoRef]time.Duration{again: day, r: 5 * day},
		FilesTotal:    12, FilesSkipped: 4,
		TooLarge: 1, Abandoned: 1, ChunkLimit: 1,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
	want = CoverageFigures{Completed: []RepoRef{again}, EverCompleted: []RepoRef{again},
		Rounds: map[RepoRef]time.Duration{again: day}, FilesTotal: 6, FilesSkipped: 2}
	if got, err := CoverageStats(ctx, db, "a", statsWindow, only("again")); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("of one repo = %+v, %v; want %+v", got, err, want)
	}
}

func TestCallStats(t *testing.T) {
	db := openTestDB(t)
	statsCall(t, db, t0, Call{TotalMS: i64(3000)})
	statsCall(t, db, t0, Call{Kind: CallJudge, Round: 1, TotalMS: i64(1000)})
	statsCall(t, db, t0, Call{Kind: CallJudge, Round: 2, TotalMS: i64(2000)})
	statsCall(t, db, t0, Call{Kind: CallJudge, Round: 1, Outcome: "timed_out"})
	statsCall(t, db, statsBefore, Call{Kind: CallJudge, Round: 1, Outcome: "refused", TotalMS: i64(9000)})
	statsCall(t, db, t0, Call{TeamSlug: "b", Kind: CallJudge, Round: 1, Outcome: "refused", TotalMS: i64(9000)})

	got, err := CallStats(t.Context(), db, "a", statsWindow)
	if err != nil {
		t.Fatal(err)
	}
	want := CallFigures{Calls: 4, ByOutcome: map[string]int{"ok": 3, "timed_out": 1}, Timed: 3,
		P50: ptr(2 * time.Second), P95: ptr(3 * time.Second), JudgeCalls: 3, JudgeFirstRounds: 2}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

func TestForgeStats(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	for _, f := range []struct {
		at time.Time
		f  Fetch
	}{
		{t0, Fetch{TeamSlug: "a", Outcome: FetchOK, Duration: 3 * time.Second, SizeBytes: i64(500)}},
		{t0, Fetch{TeamSlug: "a", Outcome: FetchOK, Duration: time.Second, SizeBytes: i64(700)}},
		{t0, Fetch{TeamSlug: "a", Outcome: FetchTooLarge, Duration: 4 * time.Second}},
		{t0, Fetch{TeamSlug: "a", Outcome: FetchFailed, Duration: 2 * time.Second}},
		{statsBefore, Fetch{TeamSlug: "a", Outcome: FetchFailed, Duration: time.Hour, SizeBytes: i64(9000)}},
		{t0, Fetch{TeamSlug: "b", Outcome: FetchTooLarge, Duration: time.Hour, SizeBytes: i64(9000)}},
	} {
		f.f.Project, f.f.Repo = "P", "r"
		if err := InsertFetch(ctx, db, f.f, f.at); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []struct {
		team string
		at   time.Time
	}{{"a", t0}, {"a", t0.Add(time.Hour)}, {"a", statsBefore}, {"b", t0}} {
		if err := InsertForgeError(ctx, db, ForgeError{TeamSlug: e.team, Method: "GET", Status: 503}, e.at); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ForgeStats(ctx, db, "a", statsWindow)
	if err != nil {
		t.Fatal(err)
	}
	want := ForgeFigures{Fetches: 4, FetchP50: ptr(2 * time.Second), FetchP95: ptr(4 * time.Second),
		MaxSizeBytes: i64(700), TooLarge: 1, Failed: 1, APIErrors: 2}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

func TestNearestRank(t *testing.T) {
	if nearestRank(nil, 50) != nil {
		t.Error("a percentile of nothing")
	}
	// The value at rank k is k.
	for _, c := range []struct{ n, p50, p95 int }{{1, 1, 1}, {2, 1, 2}, {20, 10, 19}, {21, 11, 20}} {
		var ds []time.Duration
		for i := range c.n {
			ds = append(ds, time.Duration(i+1))
		}
		p50, p95 := nearestRank(ds, 50), nearestRank(ds, 95)
		if *p50 != time.Duration(c.p50) || *p95 != time.Duration(c.p95) {
			t.Errorf("n = %d: p50 %d, p95 %d; want %d, %d", c.n, *p50, *p95, c.p50, c.p95)
		}
	}
}

// A team without rows: zero values, every map there, no error.
func TestStatsOfAnEmptyTeam(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	check := func(what string, got, want any, err error) {
		t.Helper()
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %+v, %v; want %+v", what, got, err, want)
		}
	}
	findings, err := FindingStats(ctx, db, "a", statsWindow)
	check("findings", findings, FindingFigures{ByStatus: map[string]int{FindingDroppedValidation: 0, FindingRepeat: 0,
		FindingUnjudged: 0, FindingJudgedDropped: 0, FindingNotCritical: 0, FindingCritical: 0, FindingMuted: 0}}, err)
	prs, err := PRStats(ctx, db, "a", statsWindow, t0, nil)
	check("prs", prs, PRFigures{}, err)
	cost, err := CostStats(ctx, db, "a", statsWindow)
	check("cost", cost, CostFigures{ByKind: map[string]int64{CallProfile: 0, CallScan: 0, CallJudge: 0, CallFix: 0},
		UnpricedByKind: map[string]int{CallProfile: 0, CallScan: 0, CallJudge: 0, CallFix: 0}}, err)
	tokens, err := TokenStats(ctx, db, "a", statsWindow)
	check("tokens", tokens, TokenFigures{}, err)
	repos, err := RepoCosts(ctx, db, "a", statsWindow)
	check("repos", repos, []RepoCost(nil), err)
	coverage, err := CoverageStats(ctx, db, "a", statsWindow, nil)
	check("coverage", coverage, CoverageFigures{Rounds: map[RepoRef]time.Duration{}}, err)
	calls, err := CallStats(ctx, db, "a", statsWindow)
	check("calls", calls, CallFigures{ByOutcome: map[string]int{}}, err)
	forge, err := ForgeStats(ctx, db, "a", statsWindow)
	check("forge", forge, ForgeFigures{}, err)
}
