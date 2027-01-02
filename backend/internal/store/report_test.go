package store

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

func newPR(team string) NewPR {
	return NewPR{TeamSlug: team, Project: "P", Repo: "r", Branch: "maloney/security-scan-2026-12-14", CommitID: "c1"}
}

func TestPRLifecycle(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	row, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InsertPR(ctx, db, newPR("a"), t0); !errors.Is(err, ErrLivePR) {
		t.Errorf("second live PR: %v", err)
	}
	if _, err := InsertPR(ctx, db, newPR("b"), t0); err != nil {
		t.Errorf("another team's PR in a same-named repo: %v", err)
	}
	p, err := LivePR(ctx, db, "a", "P", "r")
	if err != nil || p == nil || p.ID != row || p.State != PROpening || p.PRID != nil || !p.CreatedAt.Equal(t0) {
		t.Fatalf("opening = %+v, %v", p, err)
	}
	if err := SetPROpened(ctx, db, row, 17, t0); err != nil {
		t.Fatal(err)
	}
	if err := SetPROpened(ctx, db, row, 18, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("opening twice: %v", err)
	}
	p, err = PRByForgeID(ctx, db, "a", "P", "r", 17)
	if err != nil || p == nil || p.ID != row || p.State != PROpen || *p.PRID != 17 {
		t.Fatalf("by Bitbucket id = %+v, %v", p, err)
	}
	if p, err := PRByForgeID(ctx, db, "b", "P", "r", 17); p != nil || err != nil {
		t.Errorf("other team's lookup = %+v, %v", p, err)
	}
	if err := SetPRState(ctx, db, row, PROpening, t0); err == nil {
		t.Error("opening is no state to set")
	}
	if err := SetPRState(ctx, db, row, PRDeclined, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p, err := LivePR(ctx, db, "a", "P", "r"); p != nil || err != nil {
		t.Errorf("live after decline = %+v, %v", p, err)
	}
	p, _ = PRByForgeID(ctx, db, "a", "P", "r", 17)
	if p.State != PRDeclined || !p.ClosedAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("declined = %+v", p)
	}
	// Reopened on Bitbucket: open again, unless another PR went live since.
	if err := SetPRState(ctx, db, row, PROpen, t0); err != nil {
		t.Fatal(err)
	}
	if p, _ := LivePR(ctx, db, "a", "P", "r"); p == nil || p.ID != row || p.ClosedAt != nil {
		t.Errorf("reopened = %+v", p)
	}
	if err := SetPRState(ctx, db, row, PRMerged, t0); err != nil {
		t.Fatal(err)
	}
	next, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPRState(ctx, db, row, PROpen, t0); !errors.Is(err, ErrLivePR) {
		t.Errorf("reopen beside a live PR: %v", err)
	}
	// A stuck opening row is cleared with deleted; one never opened cannot
	// be reopened.
	if err := SetPRState(ctx, db, next, PRDeleted, t0); err != nil {
		t.Fatal(err)
	}
	if err := SetPRState(ctx, db, next, PROpen, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("reopen of a never-opened row: %v", err)
	}
	if err := SetPRState(ctx, db, 999, PROpen, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("reopen of a missing row: %v", err)
	}
	if err := SetPRState(ctx, db, 999, PRMerged, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("close of a missing row: %v", err)
	}
}

// prEvents are the PR row's events in order, their IDs left 0.
func prEvents(t *testing.T, db *sql.DB, prRowID int64) []PREvent {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `
		SELECT pr_row_id, team_slug, project_key, repo_slug, state, created_at
		FROM pr_events WHERE pr_row_id = ? ORDER BY id`, prRowID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []PREvent
	for rows.Next() {
		var e PREvent
		var created string
		if err := rows.Scan(&e.PRRowID, &e.TeamSlug, &e.Project, &e.Repo, &e.State, &created); err != nil {
			t.Fatal(err)
		}
		if e.CreatedAt, err = parseTime("created_at", created); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Every change of a PR's state is one event at its time; setting the state
// the row is in already, or a refused change, is none.
func TestPREvents(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	row, err := InsertPR(ctx, db, newPR("a"), at(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPROpened(ctx, db, row, 17, at(1)); err != nil {
		t.Fatal(err)
	}
	if err := SetPROpened(ctx, db, row, 18, at(2)); !errors.Is(err, ErrNotFound) {
		t.Errorf("opening twice: %v", err)
	}
	for _, s := range []struct {
		state string
		at    time.Time
	}{
		{PROpen, at(3)}, {PRDeclined, at(4)}, {PRDeclined, at(5)}, {PROpen, at(6)}, {PRMerged, at(7)}, {PRMerged, at(8)},
	} {
		if err := SetPRState(ctx, db, row, s.state, s.at); err != nil {
			t.Fatal(err)
		}
	}
	event := func(state string, at time.Time) PREvent {
		return PREvent{PRRowID: row, TeamSlug: "a", Project: "P", Repo: "r", State: state, CreatedAt: at}
	}
	want := []PREvent{event(PROpening, at(0)), event(PROpen, at(1)), event(PRDeclined, at(4)), event(PROpen, at(6)),
		event(PRMerged, at(7))}
	if got := prEvents(t, db, row); !slices.Equal(got, want) {
		t.Errorf("events = %+v, want %+v", got, want)
	}
}

// nextCommit is the commit of a scan no finding was posted at.
const nextCommit = "next"

// A flaw posted in a PR that closed is held back from the report of a scan at
// the commit it was last posted at, whichever of its rows was posted, and is to
// post at any other; one never posted is to post at both. A scan completed
// since does not count as the one that posted it.
func TestPostedAtCommitHeld(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	_, ids := judged(t, db, "c1", at(0), map[string]string{"x1": FindingCritical, "x2": FindingCritical})
	posted, never := ids["x1"], ids["x2"]
	report := func(finding int64, when time.Time) {
		t.Helper()
		pr, err := InsertPR(ctx, db, newPR("a"), when)
		if err != nil {
			t.Fatal(err)
		}
		if err := MarkReported(ctx, db, finding, pr, 501, when); err != nil {
			t.Fatal(err)
		}
		if err := SetPRState(ctx, db, pr, PRDeclined, when); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step, commit string, want ...int64) {
		t.Helper()
		slices.Sort(want)
		got, err := UnreportedCritical(ctx, db, "a", "P", "r", commit)
		if err != nil || !slices.Equal(findingIDs(got), append([]int64{}, want...)) {
			t.Errorf("%s: to report at %s = %v, %v; want %v", step, commit, findingIDs(got), err, want)
		}
	}
	report(posted, at(1))
	check("posted", "c1", never)
	check("posted", "c2", posted, never)

	// Found again by a scan of the same commit: a row that was never posted.
	repeat := func(commit string, when time.Time) int64 {
		t.Helper()
		_, ids := judged(t, db, commit, when, map[string]string{"x1": FindingUnjudged})
		if _, err := db.ExecContext(ctx, `UPDATE findings SET status = ?, repeat_of = ? WHERE id = ?`, FindingRepeat, posted,
			ids["x1"]); err != nil {
			t.Fatal(err)
		}
		return ids["x1"]
	}
	again := repeat("c1", at(2))
	check("found again", "c1", never)
	check("found again", "c2", again, never)

	later := repeat("c2", at(3))
	check("found at the next commit", "c2", later, never)
	report(later, at(4))
	check("posted there", "c2", never)
	check("posted there", "c1", later, never)

	report(never, at(5))
	if ok, err := ReportSettled(ctx, db, "a", "P", "r", "c2"); err != nil || !ok {
		t.Errorf("settled = %v, %v; want settled with both held back", ok, err)
	}
	check("both posted", "c2")
}

// reportFixture stores a scan with two critical findings and one not
// critical, judged.
func reportFixture(t *testing.T) (db *sql.DB, scanID int64, critical []int64) {
	t.Helper()
	sqlDB := openTestDB(t)
	ctx := t.Context()
	id, err := InsertScan(ctx, sqlDB, newScan("a", "r", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	site := FindingSite{ScanID: id, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	ids, err := InsertAnswer(ctx, sqlDB, site, scan.Answer{Kept: []scan.Finding{
		idor("injection", 3, "x1"), idor("xss", 4, "x2"), idor("idor", 5, "x3")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetVerdicts(ctx, sqlDB, []Verdict{
		{FindingID: ids.Kept[0], Status: FindingCritical, Reason: "critical"},
		{FindingID: ids.Kept[1], Status: FindingNotCritical, Reason: "limited_impact"},
		{FindingID: ids.Kept[2], Status: FindingCritical, Reason: "critical"},
	}); err != nil {
		t.Fatal(err)
	}
	return sqlDB, id, []int64{ids.Kept[0], ids.Kept[2]}
}

func findingIDs(fs []Finding) []int64 {
	out := []int64{}
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func TestReportAndMute(t *testing.T) {
	sqlDB, _, crit := reportFixture(t)
	var db Querier = sqlDB
	ctx := t.Context()

	got, err := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit)
	if err != nil || !slices.Equal(findingIDs(got), crit) {
		t.Fatalf("to report = %v, %v; want %v", findingIDs(got), err, crit)
	}
	row, err := InsertPR(ctx, sqlDB, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPROpened(ctx, sqlDB, row, 17, t0); err != nil {
		t.Fatal(err)
	}
	if err := MarkReported(ctx, db, crit[0], row, 501, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := MarkReported(ctx, db, 999, row, 502, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("mark of a missing finding: %v", err)
	}
	if got, _ := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit); !slices.Equal(findingIDs(got), crit[1:]) {
		t.Errorf("after one posted = %v", findingIDs(got))
	}
	in, err := PRFindings(ctx, db, row)
	if err != nil || len(in) != 1 || in[0].ID != crit[0] || *in[0].CommentID != 501 || !in[0].ReportedAt.Equal(t0.Add(time.Minute)) {
		t.Errorf("in PR = %+v, %v", in, err)
	}

	fs, err := FindingsByComment(ctx, db, "a", "P", "r", 17, 501)
	if err != nil || len(fs) != 1 || fs[0].ID != crit[0] {
		t.Fatalf("by comment = %+v, %v", fs, err)
	}
	f := &fs[0]
	for _, miss := range []struct {
		team string
		pr   int
		c    int64
	}{{"b", 17, 501}, {"a", 18, 501}, {"a", 17, 502}} {
		if fs, err := FindingsByComment(ctx, db, miss.team, "P", "r", miss.pr, miss.c); len(fs) != 0 || err != nil {
			t.Errorf("%+v = %+v, %v", miss, fs, err)
		}
	}

	m, created, err := InsertMute(ctx, sqlDB, crit[0], 17, 601, "alice", MuteFalsePositive, "the proxy checks it", t0.Add(2*time.Minute))
	if err != nil || !created {
		t.Fatalf("mute = %+v, %v, %v", m, created, err)
	}
	if m.Reason == nil || *m.Reason != "the proxy checks it" || m.FindingID != crit[0] || m.PRID != 17 || m.CommentID != 601 || m.MutedBy != "alice" || m.File != "api/orders.go" ||
		!slices.Equal(m.EvidenceHashes, f.EvidenceHashes) || !m.CreatedAt.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("mute row = %+v", m)
	}
	// A redelivery, or a later reply of the other kind: the first mute, not
	// created, not a second row.
	for _, kind := range []string{MuteFalsePositive, MuteAcceptedRisk} {
		again, created, err := InsertMute(ctx, sqlDB, crit[0], 17, 602, "bob", kind, "another", t0.Add(3*time.Minute))
		if err != nil || created || again.ID != m.ID || again.MutedBy != "alice" || again.Kind != MuteFalsePositive {
			t.Errorf("redelivered mute = %+v, %v, %v", again, created, err)
		}
	}
	if _, _, err := InsertMute(ctx, sqlDB, crit[1], 17, 604, "x", MuteAcceptedRisk, "", t0); err == nil {
		t.Error("an accepted risk without a reason stored")
	}
	if _, _, err := InsertMute(ctx, sqlDB, 999, 17, 603, "x", MuteFalsePositive, "", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("mute of a missing finding: %v", err)
	}
	ms, err := RepoMutes(ctx, db, "a", "P", "r")
	if err != nil || len(ms) != 1 || ms[0].ID != m.ID {
		t.Errorf("repo mutes = %+v, %v", ms, err)
	}
	fs, _ = FindingsByComment(ctx, db, "a", "P", "r", 17, 501)
	if fs[0].Status != FindingMuted {
		t.Errorf("muted finding's status = %s", fs[0].Status)
	}

	// Declined: the open critical findings go to the repo's next PR again,
	// the muted one not.
	if err := SetPRState(ctx, sqlDB, row, PRDeclined, t0); err != nil {
		t.Fatal(err)
	}
	if err := MarkReported(ctx, db, crit[1], row, 503, t0); err != nil {
		t.Fatal(err)
	}
	if got, _ := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit); !slices.Equal(findingIDs(got), crit[1:]) {
		t.Errorf("after decline = %v, want %v", findingIDs(got), crit[1:])
	}
}

// Every finding a comment stands for is returned and muted together; a
// missing one writes nothing, a redelivery creates nothing.
func TestInsertMutesCoversEveryFindingOfAComment(t *testing.T) {
	db, _, crit := reportFixture(t)
	ctx := t.Context()
	row, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPROpened(ctx, db, row, 17, t0); err != nil {
		t.Fatal(err)
	}
	for _, id := range crit {
		if err := MarkReported(ctx, db, id, row, 501, t0); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := FindingsByComment(ctx, db, "a", "P", "r", 17, 501)
	if err != nil || !slices.Equal(findingIDs(fs), crit) {
		t.Fatalf("by comment = %v, %v; want %v", findingIDs(fs), err, crit)
	}

	if _, err := InsertMutes(ctx, db, append(slices.Clone(crit), 999), 17, 601, "alice", MuteFalsePositive, "", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing finding: %v", err)
	}
	if ms, _ := RepoMutes(ctx, db, "a", "P", "r"); len(ms) != 0 {
		t.Fatalf("a failed InsertMutes wrote %+v", ms)
	}

	created, err := InsertMutes(ctx, db, crit, 17, 601, "alice", MuteFalsePositive, "", t0)
	if err != nil || !slices.Equal(created, crit) {
		t.Fatalf("created = %v, %v; want %v", created, err, crit)
	}
	ms, err := RepoMutes(ctx, db, "a", "P", "r")
	if err != nil || len(ms) != 2 {
		t.Fatalf("mutes = %+v, %v", ms, err)
	}
	fs, _ = FindingsByComment(ctx, db, "a", "P", "r", 17, 501)
	for i, f := range fs {
		if f.Status != FindingMuted || ms[i].FindingID != f.ID || !slices.Equal(ms[i].EvidenceHashes, f.EvidenceHashes) {
			t.Errorf("finding %d = %s, mute %+v", f.ID, f.Status, ms[i])
		}
	}
	if again, err := InsertMutes(ctx, db, crit, 17, 602, "bob", MuteFalsePositive, "", t0); err != nil || len(again) != 0 {
		t.Errorf("redelivery created %v, %v", again, err)
	}
}

// A finding whose comment was refused MaxCommentFailures times is given up:
// no longer to post, and no longer keeping the scan unsettled. A later
// scan's repeat of it has its own count; given up too, it takes the flaw's
// turn with it, a sibling repeat does not step in.
func TestCommentGivenUp(t *testing.T) {
	db, first, crit := reportFixture(t)
	ctx := t.Context()
	pr, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkReported(ctx, db, crit[1], pr, 501, t0); err != nil {
		t.Fatal(err)
	}
	for want := 1; want <= MaxCommentFailures; want++ {
		got, err := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit)
		if err != nil || !slices.Equal(findingIDs(got), []int64{crit[0]}) {
			t.Fatalf("before refusal %d: to report = %v, %v", want, findingIDs(got), err)
		}
		if ok, err := ReportSettled(ctx, db, "a", "P", "r", nextCommit); err != nil || ok {
			t.Fatalf("before refusal %d: settled = %v, %v; want not", want, ok, err)
		}
		if n, err := FailComment(ctx, db, crit[0]); err != nil || n != want {
			t.Fatalf("FailComment = %d, %v; want %d", n, err, want)
		}
	}
	if got, err := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit); err != nil || len(got) != 0 {
		t.Errorf("given up: to report = %v, %v; want none", findingIDs(got), err)
	}
	if ok, err := ReportSettled(ctx, db, "a", "P", "r", nextCommit); err != nil || !ok {
		t.Errorf("given up: settled = %v, %v; want settled", ok, err)
	}
	if _, err := FailComment(ctx, db, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("FailComment of a missing finding = %v, want ErrNotFound", err)
	}
	if err := SetPRState(ctx, db, pr, PRDeclined, t0); err != nil {
		t.Fatal(err)
	}
	if err := EndScan(ctx, db, first, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}

	second, err := InsertScan(ctx, db, newScan("a", "r", "c2"), t0)
	if err != nil {
		t.Fatal(err)
	}
	site := FindingSite{ScanID: second, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-15"}
	ids, err := InsertAnswer(ctx, db, site, scan.Answer{Kept: []scan.Finding{
		idor("injection", 3, "x1"), idor("injection", 3, "x1", "more")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids.Kept {
		if _, err := db.ExecContext(ctx, `UPDATE findings SET status = ?, repeat_of = ? WHERE id = ?`,
			FindingRepeat, crit[0], id); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit); err != nil || !slices.Equal(findingIDs(got), []int64{crit[1], ids.Kept[0]}) {
		t.Fatalf("later scan: to report = %v, %v; want its first repeat beside the one declined", findingIDs(got), err)
	}
	for range MaxCommentFailures {
		if _, err := FailComment(ctx, db, ids.Kept[0]); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit); err != nil || !slices.Equal(findingIDs(got), crit[1:]) {
		t.Errorf("repeat given up: to report = %v, %v; want no sibling stepping in", findingIDs(got), err)
	}
}

// A critical flaw judged in one scan, whose PR was declined, is found again
// by the next scan as a repeat: that repeat is posted, once per earlier row.
func TestUnreportedCriticalAcrossScans(t *testing.T) {
	db, first, crit := reportFixture(t)
	ctx := t.Context()
	pr1, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkReported(ctx, db, crit[0], pr1, 501, t0); err != nil {
		t.Fatal(err)
	}
	if err := SetPRState(ctx, db, pr1, PRDeclined, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InsertMute(ctx, db, crit[1], 17, 1, "x", MuteFalsePositive, "", t0); err != nil {
		t.Fatal(err)
	}
	notCritical, err := ScanFindings(ctx, db, first, FindingNotCritical)
	if err != nil || len(notCritical) != 1 {
		t.Fatalf("not critical = %v, %v", notCritical, err)
	}
	if err := EndScan(ctx, db, first, ScanAbandoned, EndHeadMoved, t0); err != nil {
		t.Fatal(err)
	}

	second, err := InsertScan(ctx, db, newScan("a", "r", "c2"), t0)
	if err != nil {
		t.Fatal(err)
	}
	site := FindingSite{ScanID: second, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-15"}
	call := CallOf(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &second, Day: "2026-12-15", Kind: CallScan},
		llm.OutcomeOK, llm.CallCost{})
	ids, err := CommitChunk(ctx, db, ChunkWrite{Site: site, Call: call, Answer: scan.Answer{Kept: []scan.Finding{
		idor("injection", 3, "x1"), idor("injection", 3, "x1", "more"), idor("idor", 5, "x3"), idor("xss", 4, "x2")}},
		Marks: AnswerMarks{RepeatOf: map[int]int64{0: crit[0], 1: crit[0], 2: crit[1], 3: notCritical[0].ID}}}, t0)
	if err != nil {
		t.Fatal(err)
	}
	rep1, rep2 := ids.Kept[0], ids.Kept[1]
	check := func(step string, want ...int64) {
		t.Helper()
		got, err := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit)
		if err != nil || !slices.Equal(findingIDs(got), append([]int64{}, want...)) {
			t.Errorf("%s: to report = %v, %v; want %v", step, findingIDs(got), err, want)
		}
	}
	check("found again", rep1)
	pr2, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkReported(ctx, db, crit[0], pr2, 601, t0); err != nil {
		t.Fatal(err)
	}
	check("earlier row in the live PR")
	if err := MarkReported(ctx, db, crit[0], pr1, 501, t0); err != nil {
		t.Fatal(err)
	}
	check("earlier row back in the closed PR", rep1)
	if err := MarkReported(ctx, db, rep2, pr2, 602, t0); err != nil {
		t.Fatal(err)
	}
	check("a repeat of it posted")
}

// repeatIn stores a scan at commit whose one finding, at line and quoting
// evidence, repeats the row of; returns the repeat.
func repeatIn(t *testing.T, db *sql.DB, commit string, of int64, line int, evidence ...string) int64 {
	t.Helper()
	ctx := t.Context()
	id, err := InsertScan(ctx, db, newScan("a", "r", commit), t0)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := CommitChunk(ctx, db, ChunkWrite{
		Site: FindingSite{ScanID: id, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-15"},
		Call: CallOf(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &id, Day: "2026-12-15", Kind: CallScan},
			llm.OutcomeOK, llm.CallCost{}),
		Answer: scan.Answer{Kept: []scan.Finding{idor("injection", line, evidence...)}},
		Marks:  AnswerMarks{RepeatOf: map[int]int64{0: of}}}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := EndScan(ctx, db, id, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	return ids.Kept[0]
}

// A flaw posted once a later scan found it again carries the judged row's
// proposal when the file is still the same blob, and none when it is not or not
// known to be: the comment names the repeat's commit. A refusal marks the row
// the proposal is stored on.
func TestUnreportedCriticalCarriesTheFix(t *testing.T) {
	for name, tc := range map[string]struct {
		judged, repeat *string
		carried        bool
	}{
		"same blob":      {ptr("o1"), ptr("o1"), true},
		"another blob":   {ptr("o1"), ptr("o2"), false},
		"repeat unknown": {ptr("o1"), nil, false},
		"judged unknown": {nil, ptr("o1"), false},
		"both unknown":   {nil, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			db, first, crit := reportFixture(t)
			ctx := t.Context()
			call := FixCall(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &first, Day: "2026-12-14"}, llm.OutcomeOK, llm.CallCost{})
			if err := CommitFix(ctx, db, call, crit[0], FindingFix{Status: FixProposed, Reason: "why", Line: 3, EndLine: 4,
				Replacement: "a\nb", Hint: "h"}); err != nil {
				t.Fatal(err)
			}
			if err := EndScan(ctx, db, first, ScanCompleted, "", t0); err != nil {
				t.Fatal(err)
			}
			again := repeatIn(t, db, "c2", crit[0], 7, "x1")
			exec(t, db, `UPDATE findings SET file_oid = ? WHERE id = ?`, tc.judged, crit[0])
			exec(t, db, `UPDATE findings SET file_oid = ? WHERE id = ?`, tc.repeat, again)
			repeat := func() Finding {
				t.Helper()
				got, err := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit)
				if err != nil || !slices.Equal(findingIDs(got), []int64{crit[1], again}) || got[0].FixStatus != nil {
					t.Fatalf("to report = %+v, %v", got, err)
				}
				return got[1]
			}
			f := repeat()
			if !tc.carried {
				if f.FixStatus != nil || f.FixReason != nil || f.FixReplacement != "" || f.FixHint != "" || f.FixLine != 0 || f.FixEndLine != 0 {
					t.Errorf("carried the fix of another version: %+v", f)
				}
				return
			}
			if f.FixStatus == nil || *f.FixStatus != FixProposed || *f.FixReason != "why" || f.FixLine != 3 || f.FixEndLine != 4 ||
				f.FixReplacement != "a\nb" || f.FixHint != "h" || f.Line != 7 {
				t.Errorf("repeat = %+v, want the judged row's fix", f)
			}
			if err := MarkFixRejected(ctx, db, again); err != nil {
				t.Fatal(err)
			}
			if r := row(t, db, crit[0]).FixReason; r == nil || *r != FixReasonCommentRejected {
				t.Errorf("the judged row's reason = %v, want it rejected", r)
			}
			if r := row(t, db, again).FixReason; r != nil {
				t.Errorf("the repeat was marked %q", *r)
			}
			if r := repeat().FixReason; r == nil || *r != FixReasonCommentRejected {
				t.Errorf("reported next with reason %v, want it rejected", r)
			}
		})
	}
}

// What the repo has to post outlives the scan that found it: a critical
// finding a later scan did not find again is still to post, until one finds
// it fixed; one found again is posted once, as the newest scan saw it.
func TestUnreportedCriticalOfTheRepo(t *testing.T) {
	db, first, crit := reportFixture(t)
	ctx := t.Context()
	if err := EndScan(ctx, db, first, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	check := func(step string, want ...int64) []Finding {
		t.Helper()
		got, err := UnreportedCritical(ctx, db, "a", "P", "r", nextCommit)
		if err != nil || !slices.Equal(findingIDs(got), append([]int64{}, want...)) {
			t.Fatalf("%s: to report = %v, %v; want %v", step, findingIDs(got), err, want)
		}
		return got
	}
	check("found", crit...)

	repeatIn(t, db, "c2", crit[0], 7, "x1")
	newest := repeatIn(t, db, "c3", crit[0], 9, "x1", "more")
	got := check("the first found again twice", crit[1], newest)
	if got[1].Line != 9 || got[1].ScanID == first {
		t.Errorf("finding = %+v, want the newest scan's line and scan", got[1])
	}
	for _, other := range [][3]string{{"b", "P", "r"}, {"a", "Q", "r"}, {"a", "P", "q"}} {
		if got, err := UnreportedCritical(ctx, db, other[0], other[1], other[2], nextCommit); err != nil || len(got) != 0 {
			t.Errorf("%v: to report = %v, %v; want none", other, findingIDs(got), err)
		}
	}

	next := newScan("a", "r", "c4")
	next.Fixed = crit[1:]
	fourth, err := InsertScan(ctx, db, next, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := EndScan(ctx, db, fourth, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	check("the second fixed", newest)
	back := repeatIn(t, db, "c5", crit[1], 5, "x3")
	check("the second back", newest, back)

	// Posted for the repeat, muted there: the judged row keeps its verdict
	// and is not posted in its place, nor is a later critical finding of its
	// own that quotes a muted line.
	if _, _, err := InsertMute(ctx, db, newest, 17, 1, "alice", MuteFalsePositive, "", t0); err != nil {
		t.Fatal(err)
	}
	check("the first muted", back)
	judged(t, db, "c6", t0, map[string]string{"more": FindingCritical})
	check("another flaw on the muted line", back)
	if ok, err := ReportSettled(ctx, db, "a", "P", "r", nextCommit); err != nil || ok {
		t.Errorf("settled = %v, %v; want not, the second was never posted", ok, err)
	}
}

func TestNotices(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	first, err := RecordNotice(ctx, db, "a", "P", "r", 17, 501, t0)
	if err != nil || !first {
		t.Fatalf("first = %v, %v", first, err)
	}
	if again, err := RecordNotice(ctx, db, "a", "P", "r", 17, 501, t0); err != nil || again {
		t.Errorf("again = %v, %v; want claimed before", again, err)
	}
	if other, err := RecordNotice(ctx, db, "a", "P", "r", 17, 502, t0); err != nil || !other {
		t.Errorf("other thread = %v, %v", other, err)
	}
	if err := DeleteNotice(ctx, db, "a", "P", "r", 17, 501); err != nil {
		t.Fatal(err)
	}
	if retry, err := RecordNotice(ctx, db, "a", "P", "r", 17, 501, t0); err != nil || !retry {
		t.Errorf("after a failed post = %v, %v; want claimable", retry, err)
	}
}
