package store

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// judged stores an ended scan of team a's P/r at commit with one finding,
// quoting the evidence, per status; returns the scan and the rows' ids.
func judged(t *testing.T, db *sql.DB, commit string, at time.Time, statuses map[string]string) (int64, map[string]int64) {
	t.Helper()
	ctx := t.Context()
	scanID, err := InsertScan(ctx, db, newScan("a", "r", commit), at)
	if err != nil {
		t.Fatal(err)
	}
	site := FindingSite{ScanID: scanID, TeamSlug: "a", Project: "P", Repo: "r", Day: at.Format(time.DateOnly)}
	ids := map[string]int64{}
	for evidence, status := range statuses {
		got, err := InsertAnswer(ctx, db, site, scan.Answer{Kept: []scan.Finding{idor("injection", 3, evidence)}})
		if err != nil {
			t.Fatal(err)
		}
		ids[evidence] = got.Kept[0]
		if status == FindingUnjudged {
			continue
		}
		if err := SetVerdicts(ctx, db, []Verdict{{FindingID: got.Kept[0], Status: status, Reason: "r"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := EndScan(ctx, db, scanID, ScanCompleted, "", at); err != nil {
		t.Fatal(err)
	}
	return scanID, ids
}

// row is one finding of team a's api/orders.go in P/r.
func row(t *testing.T, db *sql.DB, id int64) Finding {
	t.Helper()
	fs, err := FileFindings(t.Context(), db, "a", "P", "r", "api/orders.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("finding %d not found", id)
	return Finding{}
}

// A repeat of a resolved row opens it again, once however many findings of
// the answer repeat it; a repeat of an open row reopens nothing.
func TestRepeatReopens(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"fixed": FindingCritical, "open": FindingCritical})
	next := newScan("a", "r", "c2")
	next.Fixed = []int64{ids["fixed"]}
	scanID, err := InsertScan(ctx, db, next, t0)
	if err != nil {
		t.Fatal(err)
	}
	if f := row(t, db, ids["fixed"]); f.ResolvedAt == nil {
		t.Fatalf("finding = %+v, want resolved", f)
	}

	got, err := CommitChunk(ctx, db, ChunkWrite{
		Site: FindingSite{ScanID: scanID, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-15"},
		Call: CallOf(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &scanID, Day: "2026-12-15", Kind: CallScan},
			llm.OutcomeOK, llm.CallCost{}),
		Answer: scan.Answer{Kept: []scan.Finding{idor("injection", 9, "open"), idor("injection", 3, "fixed"),
			idor("xss", 4, "fixed", "y()")}},
		Marks: AnswerMarks{RepeatOf: map[int]int64{0: ids["open"], 1: ids["fixed"], 2: ids["fixed"]}},
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Reopened, []int64{ids["fixed"]}) {
		t.Errorf("reopened = %v, want %d once", got.Reopened, ids["fixed"])
	}
	if f := row(t, db, ids["fixed"]); f.ResolvedAt != nil || f.ResolvedScanID != nil {
		t.Errorf("finding = %+v, want open again", f)
	}
}

// A scan resolves the findings it is told are fixed in the transaction that
// starts it: the judged, still open ones; whatever else is named keeps as it
// is.
func TestScanResolvesFindings(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"crit": FindingCritical, "minor": FindingNotCritical,
		"open": FindingCritical, "none": FindingJudgedDropped, "muted": FindingCritical, "new": FindingUnjudged})
	if _, _, err := InsertMute(ctx, db, ids["muted"], 1, 1, "alice", "", t0); err != nil {
		t.Fatal(err)
	}
	open, err := OpenFindings(ctx, db, "a", "P", "r")
	if err != nil || len(open) != 3 {
		t.Fatalf("open = %+v, %v; want crit, minor and open", open, err)
	}

	next := newScan("a", "r", "c2")
	next.Fixed = []int64{ids["crit"], ids["minor"], ids["none"], ids["muted"], ids["new"]}
	at := t0.Add(24 * time.Hour)
	second, err := InsertScan(ctx, db, next, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"crit", "minor"} {
		if f := row(t, db, ids[name]); f.ResolvedAt == nil || !f.ResolvedAt.Equal(at) || f.ResolvedScanID == nil ||
			*f.ResolvedScanID != second {
			t.Errorf("%s = %+v, want resolved by scan %d", name, f, second)
		}
	}
	for _, name := range []string{"open", "none", "muted", "new"} {
		if f := row(t, db, ids[name]); f.ResolvedAt != nil || f.ResolvedScanID != nil {
			t.Errorf("%s = %+v, want untouched", name, f)
		}
	}
	if open, err = OpenFindings(ctx, db, "a", "P", "r"); err != nil || len(open) != 1 || open[0].ID != ids["open"] {
		t.Errorf("open = %+v, %v; want the one left", open, err)
	}

	// A later scan's start does not move the stamp of one fixed already.
	next.CommitID, next.Fixed = "c3", []int64{ids["crit"], ids["open"]}
	third, err := ReplaceScan(ctx, db, second, EndHeadMoved, next, at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if f := row(t, db, ids["crit"]); *f.ResolvedScanID != second || !f.ResolvedAt.Equal(at) {
		t.Errorf("crit = %+v, want scan %d's stamp kept", f, second)
	}
	if f := row(t, db, ids["open"]); f.ResolvedScanID == nil || *f.ResolvedScanID != third {
		t.Errorf("open = %+v, want resolved by the replacing scan %d", f, third)
	}
}
