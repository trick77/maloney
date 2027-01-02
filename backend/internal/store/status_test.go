package store

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

func TestTeamDays(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	for _, day := range []string{"2026-12-12", "2026-12-13", "2026-12-14"} {
		if _, _, err := ClaimDay(ctx, db, "a", day, t0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := FinishDay(ctx, db, "a", "2026-12-13", DayNothingToScan, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	priced := llm.CallCost{Answered: true, Profile: "m", NanoUSD: i64(1000)}
	for _, c := range []struct {
		kind string
		cost llm.CallCost
	}{{CallProfile, priced}, {CallScan, priced}, {CallJudge, priced}, {CallJudge, llm.CallCost{}}} {
		s := site
		s.Kind = c.kind
		if _, err := InsertCall(ctx, db, CallOf(s, llm.OutcomeOK, c.cost)); err != nil {
			t.Fatal(err)
		}
	}
	other := site
	other.TeamSlug, other.Kind = "b", CallScan
	if _, err := InsertCall(ctx, db, CallOf(other, llm.OutcomeOK, priced)); err != nil {
		t.Fatal(err)
	}
	got, err := TeamDays(ctx, db, "a", 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("days = %+v, %v", got, err)
	}
	if d := got[0]; d.Day != "2026-12-14" || d.BudgetCalls != 2 || d.Calls != 4 || d.CostNanoUSD != 3000 ||
		d.UnpricedCalls != 1 || d.FinishedAt != nil || !d.ClaimedAt.Equal(t0) {
		t.Errorf("today = %+v", d)
	}
	if d := got[1]; d.Day != "2026-12-13" || d.Calls != 0 || d.CostNanoUSD != 0 || *d.Outcome != DayNothingToScan {
		t.Errorf("yesterday = %+v", d)
	}
	if all, err := TeamDays(ctx, db, "a", 0); err != nil || len(all) != 3 {
		t.Errorf("all days = %d, %v", len(all), err)
	}
}

func TestRepoStatuses(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	first, err := InsertScan(ctx, db, newScan("a", "r", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := EndScan(ctx, db, first, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	noted := newScan("a", "r", "c2")
	noted.TeamNotes = true
	last, err := InsertScan(ctx, db, noted, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := SetRepoProfile(ctx, db, last, `{"frameworks":["x"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := InsertTooLargeScan(ctx, db, NewScan{TeamSlug: "a", Project: "A", Repo: "big", CommitID: "c"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := InsertTooLargeScan(ctx, db, NewScan{TeamSlug: "b", Project: "P", Repo: "r", CommitID: "c"}, t0); err != nil {
		t.Fatal(err)
	}
	site := FindingSite{ScanID: first, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	ids, err := InsertAnswer(ctx, db, site, scan.Answer{Kept: []scan.Finding{idor("xss", 1, "a"), idor("xss", 2, "b")},
		Dropped: []scan.Drop{{Finding: idor("xss", 3, "zz"), Reason: scan.DropEvidenceNotFound}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetVerdicts(ctx, db, []Verdict{{FindingID: ids.Kept[0], Status: FindingCritical, Reason: "critical"}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InsertMute(ctx, db, ids.Kept[0], 17, 1, "x", MuteFalsePositive, "", t0); err != nil {
		t.Fatal(err)
	}
	row, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}

	got, err := RepoStatuses(ctx, db, "a")
	if err != nil || len(got) != 2 {
		t.Fatalf("statuses = %+v, %v", got, err)
	}
	big, r := got[0], got[1]
	if big.Repo != "big" || big.LastScan.Status != ScanTooLarge || big.LivePR != nil || big.Open[FindingCritical] != 0 {
		t.Errorf("big = %+v", big)
	}
	if r.Repo != "r" || r.LastScan.ID != last || r.LastScan.CommitID != "c2" || r.LastScan.FilesTotal != 3 ||
		!r.LastScan.TeamNotes || big.LastScan.TeamNotes || r.LivePR == nil || r.LivePR.ID != row {
		t.Errorf("r = %+v", r)
	}
	// A muted, an unjudged and an invalid one: none is an open flaw.
	if want := map[string]int{FindingNotCritical: 0, FindingCritical: 0}; !reflect.DeepEqual(r.Open, want) {
		t.Errorf("open = %v, want %v", r.Open, want)
	}
}

// A repo's open findings are those LifecycleStats and OpenCritical count: a
// flaw found again counts once, one fixed or silenced by a mute, on a repeat
// of it too, not at all.
func TestRepoStatusesCountOpenFindings(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"one": FindingCritical, "two": FindingCritical, "fixed": FindingCritical,
		"muted": FindingCritical, "minor": FindingNotCritical, "minor fixed": FindingNotCritical, "dropped": FindingJudgedDropped,
		"new": FindingUnjudged})
	for _, name := range []string{"fixed", "minor fixed"} {
		exec(t, db, `UPDATE findings SET resolved_at = ? WHERE id = ?`, formatTime(t0), ids[name])
	}
	repeatIn(t, db, "c2", ids["two"], 21, "two")
	again := repeatIn(t, db, "c3", ids["muted"], 22, "muted")
	if _, _, err := InsertMute(ctx, db, again, 17, 7, "alice", MuteFalsePositive, "", t0); err != nil {
		t.Fatal(err)
	}
	got, err := RepoStatuses(ctx, db, "a")
	if err != nil || len(got) != 1 {
		t.Fatalf("statuses = %+v, %v", got, err)
	}
	if want := map[string]int{FindingCritical: 2, FindingNotCritical: 1}; !reflect.DeepEqual(got[0].Open, want) {
		t.Errorf("open = %v, want %v", got[0].Open, want)
	}
	if open, err := OpenCritical(ctx, db, "a", nil); err != nil || open.N != got[0].Open[FindingCritical] {
		t.Errorf("open critical = %+v, %v; the repo counts %d", open, err, got[0].Open[FindingCritical])
	}
}

func TestConversions(t *testing.T) {
	f := Finding{ID: 41, File: "a.go", Line: 3, EndLine: 4, Category: "xss", Headline: "h", Explanation: "e", Attack: "x",
		Evidence: []string{"ev"}, Related: []string{"b.go"}, Status: FindingUnjudged}
	g := f
	g.ID, g.File = 42, "b.go"
	cands, rowOf := CandidatesOf([]Finding{f, g})
	want := scan.Finding{File: "a.go", Line: 3, EndLine: 4, Category: "xss", Headline: "h", Explanation: "e", Attack: "x",
		Evidence: []string{"ev"}, Related: []string{"b.go"}}
	if len(cands) != 2 || cands[0].ID != 1 || cands[1].ID != 2 || !reflect.DeepEqual(cands[0].Finding, want) ||
		rowOf[1] != 41 || rowOf[2] != 42 {
		t.Errorf("candidates = %+v, rows %v", cands, rowOf)
	}
	run := scan.JudgeRun{
		Calls: []scan.JudgeCall{{Round: 1, Outcome: llm.OutcomeOK}, {Round: 2, Outcome: llm.OutcomeTimedOut}},
		Judged: []scan.JudgedCandidate{
			{Candidate: cands[0], Verdict: scan.VerdictCritical, Reason: "critical", Proof: []string{"p"}, Judged: true},
			{Candidate: cands[1]},
			{Candidate: scan.Candidate{ID: 9}, Verdict: scan.VerdictDropped, Judged: true},
		},
	}
	vs := VerdictsOf(run, rowOf)
	if len(vs) != 1 || vs[0].FindingID != 41 || vs[0].Status != FindingCritical || !slices.Equal(vs[0].Proof, []string{"p"}) {
		t.Errorf("verdicts = %+v", vs)
	}
	scanID := int64(5)
	site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &scanID, Day: "2026-12-14", Kind: CallScan, Round: 7}
	calls := JudgeCalls(site, run)
	if len(calls) != 2 || calls[0].Kind != CallJudge || calls[0].Round != 1 || calls[1].Round != 2 ||
		calls[1].Outcome != "timed_out" || *calls[0].ScanID != 5 {
		t.Errorf("judge calls = %+v", calls)
	}
	if c := ProfileCall(site, scan.ProfileResult{Outcome: llm.OutcomeOK}); c.Kind != CallProfile || c.Round != 0 {
		t.Errorf("profile call = %+v", c)
	}
	if c := ScanCall(site, scan.Result{Outcome: llm.OutcomeOK}); c.Kind != CallScan || c.Round != 0 {
		t.Errorf("scan call = %+v", c)
	}
	if c := FixCall(site, llm.OutcomeTimedOut, llm.CallCost{NanoUSD: i64(3)}); c.Kind != CallFix || c.Round != 0 ||
		c.Outcome != "timed_out" || *c.CostNanoUSD != 3 || *c.ScanID != 5 {
		t.Errorf("fix call = %+v", c)
	}
}

func TestCommitJudgeRun(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	site := FindingSite{ScanID: 1, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	if _, err := InsertAnswer(ctx, db, site, scan.Answer{Kept: []scan.Finding{idor("xss", 1, "a"), idor("xss", 2, "b")}}); err != nil {
		t.Fatal(err)
	}
	rows, err := ScanFindings(ctx, db, 1, FindingUnjudged)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows = %v, %v", rows, err)
	}
	cands, rowOf := CandidatesOf(rows)
	run := scan.JudgeRun{Calls: []scan.JudgeCall{{Round: 1, Outcome: llm.OutcomeOK}},
		Judged: []scan.JudgedCandidate{{Candidate: cands[0], Verdict: scan.VerdictNotCritical, Reason: "limited_impact", Judged: true},
			{Candidate: cands[1]}}}
	callSite := CallSite{TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	if err := CommitJudgeRun(ctx, db, callSite, run, rowOf); err != nil {
		t.Fatal(err)
	}
	if left, _ := ScanFindings(ctx, db, 1, FindingUnjudged); len(left) != 1 || left[0].ID != rows[1].ID {
		t.Errorf("left unjudged = %+v", left)
	}
	if nc, _ := ScanFindings(ctx, db, 1, FindingNotCritical, FindingCritical); len(nc) != 1 || nc[0].ID != rows[0].ID {
		t.Errorf("judged = %+v", nc)
	}
	// Judging the same row again rolls the whole run back, its calls too.
	if err := CommitJudgeRun(ctx, db, callSite, run, rowOf); err == nil {
		t.Fatal("a judged row was judged again")
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM calls WHERE kind = 'judge'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("judge calls = %d, %v; want the first run's only", n, err)
	}
	if err := InsertCalls(ctx, db, JudgeCalls(callSite, run)); err != nil {
		t.Fatal(err)
	}
	if err := InsertCalls(ctx, db, []Call{{Kind: "agent", Day: "2026-12-14"}}); err == nil {
		t.Error("a bad call was stored")
	}
	byFile, err := FileFindings(ctx, db, "a", "P", "r", "api/orders.go", FindingUnjudged)
	if err != nil || len(byFile) != 1 {
		t.Errorf("file filter = %+v, %v", byFile, err)
	}
}
