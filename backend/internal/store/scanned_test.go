package store

import (
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// A chunk and a cursor move record the files read, a file read again with its
// new blob id; what fails to move the cursor records nothing. A new scan
// forgets the files it is told to, of its repo alone.
func TestScannedFiles(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	known := func(team, repo string) map[string]KnownFile {
		t.Helper()
		got, err := KnownFiles(ctx, db, team, "P", repo)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	first, err := InsertScan(ctx, db, newScan("a", "r", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if at, err := OldestRead(ctx, db, "a", "P", "r"); err != nil || at != nil {
		t.Errorf("oldest of none = %v, %v", at, err)
	}
	// Not UTF-8, as git allows.
	const odd = "caf\xe9.go"
	write := ChunkWrite{Site: FindingSite{ScanID: first, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"},
		Call: CallOf(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &first, Day: "2026-12-14", Kind: CallScan},
			llm.OutcomeOK, llm.CallCost{}),
		Next: chunk.Cursor{Index: 2}, Scanned: 2, Read: []ReadFile{{Path: "a.go", OID: "a1"}, {Path: odd, OID: "o1"}}}
	if _, err := CommitChunk(ctx, db, write, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := AdvanceCursor(ctx, db, first, Advance{Done: true, Scanned: 1, Read: []ReadFile{{Path: "empty.go", OID: "e1"}}},
		t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got := known("a", "r")
	if want := []string{"a.go", odd, "empty.go"}; !slices.Equal(slices.Sorted(maps.Keys(got)), want) {
		t.Fatalf("known = %+v, want %q", got, want)
	}
	if f := got["a.go"]; f.FileOID != "a1" || f.ScanID != first || !f.ScannedAt.Equal(t0.Add(time.Minute)) || f.Unsettled ||
		f.TeamSlug != "a" || f.Project != "P" || f.Repo != "r" {
		t.Errorf("a.go = %+v", f)
	}
	if at, err := OldestRead(ctx, db, "a", "P", "r"); err != nil || at == nil || !at.Equal(t0.Add(time.Minute)) {
		t.Errorf("oldest = %v, %v; want the first chunk's", at, err)
	}

	// Another repo's scan, and one of another team, record their own.
	other, err := InsertScan(ctx, db, newScan("b", "r", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := AdvanceCursor(ctx, db, other, Advance{Read: []ReadFile{{Path: "a.go", OID: "a1"}}}, t0); err != nil {
		t.Fatal(err)
	}
	if err := EndScan(ctx, db, first, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}
	// An ended scan moves no cursor, so it records nothing.
	write.Read = []ReadFile{{Path: "late.go", OID: "l1"}}
	if _, err := CommitChunk(ctx, db, write, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("chunk on an ended scan: %v", err)
	}
	if err := AdvanceCursor(ctx, db, first, Advance{Read: write.Read}, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("advance of an ended scan: %v", err)
	}
	if _, ok := known("a", "r")["late.go"]; ok {
		t.Error("a file recorded though the cursor did not move")
	}

	next := newScan("a", "r", "c2")
	next.FilesUnchanged, next.Forget = 1, []string{"a.go", odd, "never-read.go"}
	second, err := InsertScan(ctx, db, next, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if s := mustScan(t)(GetScan(ctx, db, second)); s.FilesUnchanged != 1 {
		t.Errorf("second scan = %+v, want 1 file unchanged", s)
	}
	if got := known("a", "r"); len(got) != 1 || got["empty.go"].ScanID != first {
		t.Errorf("known after the second scan's start = %+v, want empty.go alone", got)
	}
	if got := known("b", "r"); len(got) != 1 {
		t.Errorf("team b's = %+v, want its own kept", got)
	}
	// Read again: the row is the newer scan's.
	if err := AdvanceCursor(ctx, db, second, Advance{Read: []ReadFile{{Path: "empty.go", OID: "e2"}}}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if f := known("a", "r")["empty.go"]; f.FileOID != "e2" || f.ScanID != second || !f.ScannedAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("empty.go = %+v, want the second scan's", f)
	}
}

// A file whose scan left a finding of it unjudged is unsettled, however the
// scan ended; one with an open finding only when the scan did not complete.
func TestKnownFilesUnsettled(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	day := "2026-12-14"
	// An open finding in seen.go from a scan long over.
	old, err := InsertAnswer(ctx, db, FindingSite{ScanID: 90, TeamSlug: "a", Project: "P", Repo: "r", Day: day},
		scan.Answer{Kept: []scan.Finding{fileFinding("seen.go"), fileFinding("fixed.go")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetVerdicts(ctx, db, []Verdict{{FindingID: old.Kept[0], Status: FindingCritical, Reason: "critical"},
		{FindingID: old.Kept[1], Status: FindingCritical, Reason: "critical"}}); err != nil {
		t.Fatal(err)
	}
	exec(t, db, `UPDATE findings SET resolved_at = ?, resolved_scan_id = 91 WHERE id = ?`, formatTime(t0), old.Kept[1])

	for name, tc := range map[string]struct {
		status, reason string
		want           []string
	}{
		"completed": {ScanCompleted, "", []string{"unjudged.go"}},
		"abandoned": {ScanAbandoned, EndTooManyFailures, []string{"seen.go", "unjudged.go"}},
	} {
		id, err := InsertScan(ctx, db, newScan("a", "r", "c"), t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := AdvanceCursor(ctx, db, id, Advance{Done: true, Read: []ReadFile{{"clean.go", "1"}, {"fixed.go", "1"},
			{"seen.go", "1"}, {"unjudged.go", "1"}}}, t0); err != nil {
			t.Fatal(err)
		}
		if _, err := InsertAnswer(ctx, db, FindingSite{ScanID: id, TeamSlug: "a", Project: "P", Repo: "r", Day: day},
			scan.Answer{Kept: []scan.Finding{fileFinding("unjudged.go")}}); err != nil {
			t.Fatal(err)
		}
		if err := EndScan(ctx, db, id, tc.status, tc.reason, t0); err != nil {
			t.Fatal(err)
		}
		got, err := KnownFiles(ctx, db, "a", "P", "r")
		if err != nil {
			t.Fatal(err)
		}
		var unsettled []string
		for _, p := range slices.Sorted(maps.Keys(got)) {
			if got[p].Unsettled {
				unsettled = append(unsettled, p)
			}
		}
		if !slices.Equal(unsettled, tc.want) {
			t.Errorf("%s: unsettled = %v, want %v", name, unsettled, tc.want)
		}
	}
}

func fileFinding(path string) scan.Finding {
	f := idor("injection", 3, "x")
	f.File = path
	return f
}
