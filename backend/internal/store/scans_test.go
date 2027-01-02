package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

func newScan(team, repo, commit string) NewScan {
	return NewScan{TeamSlug: team, Project: "P", Repo: repo, Branch: "main", CommitID: commit, OrderHash: "h1", FilesTotal: 3}
}

// mustScan(t)(GetScan(…)) is the scan, failing the test on an error or none.
func mustScan(t *testing.T) func(*Scan, error) Scan {
	return func(s *Scan, err error) Scan {
		t.Helper()
		if err != nil || s == nil {
			t.Fatalf("scan = %+v, %v", s, err)
		}
		return *s
	}
}

func TestScanLifecycle(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	id, err := InsertScan(ctx, db, newScan("a", "r", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InsertScan(ctx, db, newScan("a", "r2", "c9"), t0); !errors.Is(err, ErrScanRunning) {
		t.Errorf("second running scan: %v", err)
	}
	if _, err := InsertScan(ctx, db, newScan("b", "r", "c1"), t0); err != nil {
		t.Errorf("another team's scan: %v", err)
	}
	s := mustScan(t)(RunningScan(ctx, db, "a"))
	if s.ID != id || s.Status != ScanRunning || s.CommitID != "c1" || s.OrderHash != "h1" || s.FilesTotal != 3 ||
		!s.StartedAt.Equal(t0) || !s.UpdatedAt.Equal(t0) || s.FinishedAt != nil {
		t.Errorf("running = %+v", s)
	}

	// A chunk: call, findings, cursor in one transaction.
	site := FindingSite{ScanID: id, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	call := CallOf(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &id, Day: "2026-12-14", Kind: CallScan},
		llm.OutcomeOK, llm.CallCost{})
	ans := scan.Answer{Kept: []scan.Finding{idor("injection", 3, "a"), idor("xss", 4, "b"), idor("idor", 5, "c")}}
	ids, err := CommitChunk(ctx, db, ChunkWrite{Site: site, Call: call, Answer: ans,
		Marks: AnswerMarks{Muted: []int{1}, RepeatOf: map[int]int64{2: 99}},
		Next:  chunk.Cursor{Index: 1, Line: 40}, Scanned: 1, Skipped: 1}, t0.Add(time.Minute))
	if err != nil || len(ids.Kept) != 3 {
		t.Fatalf("CommitChunk = %+v, %v", ids, err)
	}
	rows, err := ScanFindings(ctx, db, id)
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	if rows[0].Status != FindingUnjudged || rows[1].Status != FindingMuted || rows[2].Status != FindingRepeat ||
		*rows[2].RepeatOf != 99 {
		t.Errorf("statuses = %s %s %s", rows[0].Status, rows[1].Status, rows[2].Status)
	}
	if un, err := ScanFindings(ctx, db, id, FindingUnjudged); err != nil || len(un) != 1 || un[0].ID != ids.Kept[0] {
		t.Errorf("unjudged = %+v, %v", un, err)
	}
	if n, err := FailChunk(ctx, db, id, &call, t0.Add(2*time.Minute)); err != nil || n != 1 {
		t.Errorf("fail 1 = %d, %v", n, err)
	}
	if n, err := FailChunk(ctx, db, id, nil, t0.Add(3*time.Minute)); err != nil || n != 2 {
		t.Errorf("fail 2 = %d, %v", n, err)
	}
	s = mustScan(t)(GetScan(ctx, db, id))
	if s.NextIndex != 1 || s.NextLine != 40 || s.FilesScanned != 1 || s.FilesSkipped != 1 || s.FailedAttempts != 2 ||
		s.ChunksScanned != 1 || !s.UpdatedAt.Equal(t0.Add(3*time.Minute)) {
		t.Errorf("after chunk and failures = %+v", s)
	}
	var calls int
	if err := db.QueryRow(`SELECT count(*) FROM calls WHERE scan_id = ?`, id).Scan(&calls); err != nil || calls != 2 {
		t.Errorf("calls = %d, %v; want the chunk's and the failed one", calls, err)
	}

	// A bad mark rolls the whole chunk back: no call, no finding, no cursor.
	_, err = CommitChunk(ctx, db, ChunkWrite{Site: site, Call: call, Answer: ans,
		Marks: AnswerMarks{Muted: []int{0}, RepeatOf: map[int]int64{0: 1}}, Next: chunk.Cursor{Index: 2}}, t0)
	if err == nil {
		t.Fatal("a kept finding both muted and a repeat was stored")
	}
	if _, err := CommitChunk(ctx, db, ChunkWrite{Site: site, Call: call, Answer: ans, Marks: AnswerMarks{Muted: []int{7}}}, t0); err == nil {
		t.Error("a mute mark out of range was stored")
	}
	if err := db.QueryRow(`SELECT count(*) FROM calls WHERE scan_id = ?`, id).Scan(&calls); err != nil || calls != 2 {
		t.Errorf("calls after rollbacks = %d, %v", calls, err)
	}

	// The last chunk: the cursor goes to the end, failures reset.
	if _, err := CommitChunk(ctx, db, ChunkWrite{Site: site, Call: call, Done: true, Scanned: 2}, t0.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	s = mustScan(t)(GetScan(ctx, db, id))
	if s.NextIndex != 3 || s.NextLine != 0 || s.FilesScanned != 3 || s.FailedAttempts != 0 || s.ChunksScanned != 2 {
		t.Errorf("done = %+v; want 2 chunks, the rolled back ones uncounted", s)
	}
	if err := ResetCursor(ctx, db, id, ScanList{OrderHash: "h2", FilesTotal: 5, FilesUnchanged: 4, FilesClientUnread: 3,
		QuietFiles: []string{"ui/a.ts", "ui/b\n.ts"}}, t0.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	s = mustScan(t)(GetScan(ctx, db, id))
	if s.FilesClientUnread != 3 || !slices.Equal(s.QuietFiles, []string{"ui/a.ts", "ui/b\n.ts"}) {
		t.Errorf("reset = %+v, want its client files", s)
	}
	if s.NextIndex != 0 || s.OrderHash != "h2" || s.FilesTotal != 5 || s.FilesUnchanged != 4 || s.FilesScanned != 0 || s.FilesSkipped != 0 ||
		s.ChunksScanned != 0 {
		t.Errorf("reset = %+v", s)
	}
	if err := EndScan(ctx, db, id, ScanRunning, "", t0); err == nil {
		t.Error("running is no end status")
	}
	if err := EndScan(ctx, db, id, ScanCompleted, "", t0.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := EndScan(ctx, db, id, ScanAbandoned, "x", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("ending an ended scan: %v", err)
	}
	if _, err := CommitChunk(ctx, db, ChunkWrite{Site: site, Call: call}, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("chunk on an ended scan: %v", err)
	}
	if _, err := FailChunk(ctx, db, id, nil, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("failure on an ended scan: %v", err)
	}
	if err := ResetCursor(ctx, db, id, ScanList{OrderHash: "h3", FilesTotal: 1}, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("reset of an ended scan: %v", err)
	}
	s = mustScan(t)(LastScan(ctx, db, "a", "P", "r"))
	if s.ID != id || s.EndReason != nil || !s.FinishedAt.Equal(t0.Add(6*time.Minute)) {
		t.Errorf("completed = %+v", s)
	}
	if s, err := RunningScan(ctx, db, "a"); s != nil || err != nil {
		t.Errorf("running after end = %+v, %v", s, err)
	}
}

func TestReplaceAndTooLarge(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	old, err := InsertScan(ctx, db, newScan("a", "r", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := ReplaceScan(ctx, db, old, EndHeadMoved, newScan("a", "r", "c2"), t0.Add(time.Hour))
	if err != nil || id == old {
		t.Fatalf("replace = %d, %v", id, err)
	}
	o := mustScan(t)(GetScan(ctx, db, old))
	if o.Status != ScanAbandoned || *o.EndReason != EndHeadMoved {
		t.Errorf("old = %+v", o)
	}
	if s := mustScan(t)(LastScan(ctx, db, "a", "P", "r")); s.ID != id || s.CommitID != "c2" || s.Status != ScanRunning {
		t.Errorf("last = %+v", s)
	}
	// Replacing a scan no longer running changes nothing.
	if _, err := ReplaceScan(ctx, db, old, EndHeadMoved, newScan("a", "r", "c3"), t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("replace of an ended scan: %v", err)
	}
	big, err := InsertTooLargeScan(ctx, db, newScan("a", "huge", "c1"), t0)
	if err != nil {
		t.Fatalf("too large beside a running scan: %v", err)
	}
	b := mustScan(t)(GetScan(ctx, db, big))
	if b.Status != ScanTooLarge || *b.EndReason != EndTooLarge || !b.FinishedAt.Equal(t0) {
		t.Errorf("too large = %+v", b)
	}
	if s, err := LastScan(ctx, db, "a", "P", "never"); s != nil || err != nil {
		t.Errorf("never scanned = %+v, %v", s, err)
	}
}

func TestRotationOrder(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	scanAt := func(project, repo string, at time.Time) {
		t.Helper()
		s := newScan("a", repo, "c")
		s.Project = project
		id, err := InsertScan(ctx, db, s, at)
		if err != nil {
			t.Fatal(err)
		}
		if err := EndScan(ctx, db, id, ScanCompleted, "", at); err != nil {
			t.Fatal(err)
		}
	}
	scanAt("P", "old", t0)
	scanAt("P", "new", t0.Add(2*time.Hour))
	scanAt("p", "mid", t0.Add(time.Hour))
	scanAt("P", "tie-b", t0.Add(30*time.Minute))
	scanAt("P", "tie-a", t0.Add(30*time.Minute))
	// Another team's scan of a candidate does not count.
	if _, err := InsertTooLargeScan(ctx, db, NewScan{TeamSlug: "b", Project: "P", Repo: "fresh"}, t0.Add(9*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Client code alone waits for the other first scans, not for a rescan; on a
	// scanned repo the mark says nothing.
	for _, repo := range []string{"a-ui", "new"} {
		for range 2 {
			if err := MarkClientOnly(ctx, db, "a", "p", repo, t0); err != nil {
				t.Fatal(err)
			}
		}
	}
	cands := []RepoRef{{"P", "a-ui"}, {"P", "new"}, {"P", "mid"}, {"Q", "fresh"}, {"P", "tie-b"}, {"P", "old"}, {"P", "fresh"}, {"P", "tie-a"}}
	got, err := RotationOrder(ctx, db, "a", cands)
	if err != nil {
		t.Fatal(err)
	}
	want := []RepoRef{{"P", "fresh"}, {"Q", "fresh"}, {"P", "a-ui"}, {"P", "old"}, {"P", "tie-a"}, {"P", "tie-b"}, {"P", "mid"}, {"P", "new"}}
	if !slices.Equal(got, want) {
		t.Errorf("order = %v\nwant    %v", got, want)
	}
	if cands[0] != (RepoRef{"P", "a-ui"}) {
		t.Error("the caller's slice was reordered")
	}
	due, err := FirstScansDue(ctx, db, "a", cands)
	if want := []RepoRef{{"Q", "fresh"}, {"P", "fresh"}}; err != nil || !slices.Equal(due, want) {
		t.Errorf("first scans due = %v, %v; want %v", due, err, want)
	}
}
