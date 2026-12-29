package run

import (
	"testing"

	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// isCut reports whether the scan ended completed at the chunk limit.
func isCut(s *store.Scan) bool {
	return s.Status == store.ScanCompleted && s.EndReason != nil && *s.EndReason == store.EndChunkLimit
}

// A repo needing more chunks than the cap: the scan ends after the cap's
// chunks as a completed scan, judged, reported and its clone gone, even with
// the day's calls spent by that last chunk. It holds no slot: the next day
// takes the next repo, the one after goes on with the files left.
func TestChunkLimitCutsScan(t *testing.T) {
	e := newEnv(t, 3)
	e.scan.MaxChunksPerRepo = 2
	e.scan.MaxReposPerDay = 1
	e.addRepo("PRJ", "a", goFiles(4))
	e.addRepo("PRJ", "b", goFiles(1))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if n := e.model.calls(scan.SchemaName); n != 2 {
		t.Errorf("scan calls = %d, want the cap's 2", n)
	}
	a := e.lastScan("t1", "PRJ", "a")
	if !isCut(a) || a.ChunksScanned != 2 || a.FilesScanned != 2 || a.FilesTotal != 4 {
		t.Fatalf("a = %+v, want completed chunk_limit after 2 of 4 files", a)
	}
	if n := e.model.calls(scan.JudgeSchemaName); n == 0 {
		t.Error("the cut scan's findings were not judged")
	}
	if got := e.reporter.counts(); got[a.ID] != 1 {
		t.Errorf("reports = %v, want the cut scan reported once", got)
	}
	if e.hasClone("t1", "PRJ", "a") {
		t.Error("the cut scan's clone is still on disk")
	}
	if s, err := store.RunningScan(t.Context(), e.db, "t1"); err != nil || s != nil {
		t.Errorf("running scan = %+v, %v; want none", s, err)
	}

	e.runDay(e.runner(), tm, day2)
	if got := e.scannedRepos("t1"); !equalRepos(got, "a", "b") {
		t.Fatalf("scans after day 2 = %v, want b next", got)
	}
	if b := e.lastScan("t1", "PRJ", "b"); b.Status != store.ScanCompleted || b.EndReason != nil {
		t.Errorf("b = %+v, want completed without a reason", b)
	}

	e.runDay(e.runner(), tm, day3)
	if got := e.scannedRepos("t1"); !equalRepos(got, "a", "b", "a") {
		t.Fatalf("scans after day 3 = %v, want the cut a gone on with at its unchanged head", got)
	}
	if a := e.lastScan("t1", "PRJ", "a"); a.EndReason != nil || a.FilesTotal != 2 || a.FilesUnchanged != 2 {
		t.Errorf("a = %+v, want its other two files read", a)
	}
}

// A repo that needs exactly the cap's chunks completes as any other: its
// last chunk is the end of its order, not a cut.
func TestChunkLimitExactIsNoCut(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxChunksPerRepo = 2
	e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	a := e.lastScan("t1", "PRJ", "a")
	if a.Status != store.ScanCompleted || a.EndReason != nil || a.ChunksScanned != 2 || a.FilesScanned != 2 {
		t.Errorf("a = %+v, want completed over both files, no reason", a)
	}
	if n := e.model.calls(scan.SchemaName); n != 2 {
		t.Errorf("scan calls = %d, want 2", n)
	}
}

// A failed scan call consumes nothing of the cap: the next day still scans
// the cap's chunks.
func TestChunkLimitFailedCallNotCounted(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxChunksPerRepo = 2
	e.addRepo("PRJ", "a", goFiles(3))
	e.model.failScans = 1
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if got := e.dayOutcome("t1", day1); got != store.DayModelFailed {
		t.Fatalf("day 1 outcome = %q, want %q", got, store.DayModelFailed)
	}
	if a := e.lastScan("t1", "PRJ", "a"); a.Status != store.ScanRunning || a.ChunksScanned != 0 {
		t.Fatalf("a after day 1 = %+v, want running with no chunk counted", a)
	}

	e.runDay(e.runner(), tm, day2)
	if n := e.model.calls(scan.SchemaName); n != 3 {
		t.Errorf("scan calls = %d, want the failed one and the cap's 2", n)
	}
	if a := e.lastScan("t1", "PRJ", "a"); !isCut(a) || a.ChunksScanned != 2 || a.FilesScanned != 2 {
		t.Errorf("a after day 2 = %+v, want cut after 2 of 3 files", a)
	}
}

// The count survives the days: a scan whose calls ran out after one chunk
// is cut after one more the next day.
func TestChunkLimitSpansDays(t *testing.T) {
	e := newEnv(t, 2)
	e.scan.MaxChunksPerRepo = 2
	e.addRepo("PRJ", "a", goFiles(4))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	if a := e.lastScan("t1", "PRJ", "a"); a.Status != store.ScanRunning || a.ChunksScanned != 1 {
		t.Fatalf("a after day 1 = %+v, want running after 1 chunk", a)
	}

	e.runDay(e.runner(), tm, day2)
	if n := e.budgetUsed("t1", day2); n != 1 {
		t.Errorf("day 2 budget calls = %d, want the one chunk up to the cap", n)
	}
	if a := e.lastScan("t1", "PRJ", "a"); !isCut(a) || a.ChunksScanned != 2 || a.FilesScanned != 2 {
		t.Errorf("a after day 2 = %+v, want cut after 2 of 4 files", a)
	}
}

// A scan whose order restarts at index 0 counts its chunks from there: the
// chunk before the restart is not held against the cap, so the day after
// scans the cap's two chunks, not one.
func TestChunkLimitOrderResetStartsOver(t *testing.T) {
	e := newEnv(t, 2)
	e.scan.MaxChunksPerRepo = 2
	e.addRepo("PRJ", "a", goFiles(4))
	tm := team("t1", whole("PRJ"))

	e.runDay(e.runner(), tm, day1)
	a := e.lastScan("t1", "PRJ", "a")
	if a.ChunksScanned != 1 {
		t.Fatalf("a after day 1 = %+v, want 1 chunk", a)
	}
	if _, err := e.db.ExecContext(t.Context(), `UPDATE scans SET order_hash = 'stale' WHERE id = ?`, a.ID); err != nil {
		t.Fatal(err)
	}

	e.runDay(e.runner(), tm, day2)
	if n := e.model.calls(scan.SchemaName); n != 3 {
		t.Errorf("scan calls = %d, want 1 on day 1 and the cap's 2 after the reset", n)
	}
	if a := e.lastScan("t1", "PRJ", "a"); !isCut(a) || a.ChunksScanned != 2 || a.FilesScanned != 2 {
		t.Errorf("a after day 2 = %+v, want cut after 2 chunks since the reset", a)
	}
}
