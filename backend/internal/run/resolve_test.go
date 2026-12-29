package run

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// openRow is a stored open finding of file, quoting the lines.
func openRow(id int64, file string, evidence ...string) store.Finding {
	return store.Finding{ID: id, File: file, Status: store.FindingCritical,
		EvidenceHashes: scan.EvidenceHashes(scan.Finding{Evidence: evidence})}
}

// Fixed is a finding whose file is gone or holds none of its lines; one line
// left, wherever it moved, keeps it open, as does a file that is there but
// cannot be shown. Each file is read once.
func TestFixedAt(t *testing.T) {
	reads := map[string]int{}
	read := func(_ context.Context, p string) (string, error) {
		reads[p]++
		switch p {
		case "a.go":
			return "package a\n\n\t\tq := id // moved and indented\n", nil
		case "gone.go":
			return "", fmt.Errorf("%s: %w", p, gitrepo.ErrNoEntry)
		case "link.go":
			return "", gitrepo.ErrNotFile
		case "big.go":
			return "", gitrepo.ErrFileTooLarge
		case "bin.go":
			return "", chunk.ErrBinary
		}
		return "", nil
	}
	fixed, err := fixedAt(t.Context(), read, []store.Finding{
		openRow(1, "a.go", "q := id // moved and indented", "db.Query(q)"),
		openRow(2, "a.go", "db.Query(q)"),
		openRow(3, "a.go"), // quotes nothing: nothing to miss
		openRow(4, "gone.go", "db.Query(q)"),
		openRow(5, "link.go", "db.Query(q)"),
		openRow(6, "link.go", "q := id"),
		openRow(7, "big.go", "db.Query(q)"),
		openRow(8, "bin.go", "db.Query(q)"),
		openRow(9, "empty.go", "db.Query(q)"),
	})
	if got := idsOf(fixed); err != nil || !slices.Equal(got, []int64{2, 4, 9}) {
		t.Errorf("fixed = %v, %v; want 2, 4 and 9", got, err)
	}
	for p, n := range reads {
		if n != 1 {
			t.Errorf("%s read %d times, want once", p, n)
		}
	}
}

// A reader that breaks fails the check: nothing is taken for fixed.
func TestFixedAtReaderBroken(t *testing.T) {
	read := func(_ context.Context, p string) (string, error) {
		if p == "a.go" {
			return "", nil
		}
		return "", gitrepo.ErrReaderBroken
	}
	fixed, err := fixedAt(t.Context(), read, []store.Finding{openRow(1, "a.go", "x()"), openRow(2, "b.go", "x()")})
	if !errors.Is(err, gitrepo.ErrReaderBroken) || fixed != nil {
		t.Errorf("fixedAt = %v, %v; want the reader's error and nothing fixed", fixed, err)
	}
}

// The next scan's start resolves the findings its commit fixed, and those
// only; one found again later is reopened.
func TestScanStartResolves(t *testing.T) {
	e := newEnv(t, 10)
	repo := e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	first := e.lastScan("t1", "PRJ", "a")
	if open, err := store.OpenFindings(t.Context(), e.db, "t1", "PRJ", "a"); err != nil || len(open) != 2 {
		t.Fatalf("open after day 1 = %+v, %v; want both files' findings", open, err)
	}

	e.commit(repo, "f01.go", "package main\n")
	var logs bytes.Buffer
	r := e.runner()
	r.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.runDay(r, tm, day2)
	second := e.lastScan("t1", "PRJ", "a")
	rows, err := store.ScanFindings(t.Context(), e.db, first.ID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("scan 1's findings = %+v, %v", rows, err)
	}
	for _, f := range rows {
		switch resolved := f.ResolvedScanID != nil && *f.ResolvedScanID == second.ID && f.ResolvedAt != nil; {
		case f.File == "f01.go" && !resolved:
			t.Errorf("finding = %+v, want resolved by scan %d", f, second.ID)
		case f.File == "f02.go" && f.ResolvedAt != nil:
			t.Errorf("finding = %+v, want open", f)
		}
	}
	if n := strings.Count(logs.String(), "finding_resolved"); n != 1 {
		t.Errorf("finding_resolved logged %d times, want once:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "SELECT") {
		t.Errorf("the evidence is in the log:\n%s", logs.String())
	}

	// The line comes back: the same finding is open again, not a new one.
	e.commit(repo, "f01.go", vulnFile("f01"))
	e.runDay(r, tm, day3)
	open, err := store.OpenFindings(t.Context(), e.db, "t1", "PRJ", "a")
	if err != nil || len(open) != 2 || open[0].ScanID != first.ID || open[1].ScanID != first.ID {
		t.Errorf("open after day 3 = %+v, %v; want scan 1's two findings", open, err)
	}
	if n := strings.Count(logs.String(), "finding_reopened"); n != 1 {
		t.Errorf("finding_reopened logged %d times, want once:\n%s", n, logs.String())
	}
}

// A completed scan that did not find an open finding again resolves it only
// when it read the finding's file whole and the file changed since the finding
// was last seen; the quoted line stands in every case.
func TestNotFoundAgain(t *testing.T) {
	touched := vulnFile("f02") + "// checked by the caller now\n"
	for name, tc := range map[string]struct {
		// body is f02.go on day two, "" for as it was; blind that the model
		// says nothing about it.
		body  string
		blind bool
		// setup changes the env between the days.
		setup func(*env)
		want  bool
	}{
		"changed, not found":   {body: touched, blind: true, want: true},
		"changed, found again": {body: touched},
		"unchanged":            {blind: true},
		"no blob id stored": {blind: true, want: true, setup: func(e *env) {
			if _, err := e.db.ExecContext(e.t.Context(), `UPDATE findings SET file_oid = NULL`); err != nil {
				e.t.Fatal(err)
			}
		}},
		// One file per chunk, f01 first: the cap leaves f02 unread.
		"behind the chunk limit": {body: touched, blind: true, setup: func(e *env) { e.scan.MaxChunksPerRepo = 1 }},
		"last before the chunk limit": {body: touched, blind: true, want: true,
			setup: func(e *env) { e.scan.MaxChunksPerRepo = 2 }},
		// No line of it fits a chunk any more: skipped, not read.
		"skipped":  {body: touched, blind: true, setup: func(e *env) { e.scan.ChunkTokens = 4 }},
		"excluded": {body: "// Code generated by x. DO NOT EDIT.\n" + touched, blind: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 20)
			repo := e.addRepo("PRJ", "a", goFiles(3))
			tm := team("t1", whole("PRJ"))
			e.runDay(e.runner(), tm, day1)

			if tc.setup != nil {
				tc.setup(e)
			}
			e.commit(repo, "f03.go", vulnFile("f03")+"// moves the head\n")
			if tc.body != "" {
				e.commit(repo, "f02.go", tc.body)
			}
			if tc.blind {
				e.model.blind = []string{"f02.go"}
			}
			e.runDay(e.runner(), tm, day2)
			second := e.lastScan("t1", "PRJ", "a")
			if second.Status != store.ScanCompleted {
				t.Fatalf("scan 2 = %+v, want completed", second)
			}
			rows, err := store.FileFindings(t.Context(), e.db, "t1", "PRJ", "a", "f02.go", store.FindingNotCritical)
			if err != nil || len(rows) != 1 {
				t.Fatalf("f02.go's findings = %+v, %v; want the one", rows, err)
			}
			f := rows[0]
			if got := f.ResolvedAt != nil; got != tc.want {
				t.Fatalf("finding = %+v, want resolved %v", f, tc.want)
			}
			if tc.want && (*f.ResolvedReason != store.ResolvedNotFoundAgain || *f.ResolvedScanID != second.ID) {
				t.Errorf("resolved %q by scan %d, want %q by %d", *f.ResolvedReason, *f.ResolvedScanID,
					store.ResolvedNotFoundAgain, second.ID)
			}
		})
	}
}

// What a file's rows say about one of its open findings.
func TestMissed(t *testing.T) {
	const now = 9 // the completing scan
	oid := func(s string) *string { return &s }
	of := int64(1)
	f := openRow(1, "a.go", "x()", "y()")
	f.ScanID, f.FileOID = 1, oid("old")
	row := func(scanID int64, file *string, repeatOf *int64, evidence ...string) store.Finding {
		r := openRow(10+scanID, "a.go", evidence...)
		r.ScanID, r.FileOID, r.RepeatOf = scanID, file, repeatOf
		return r
	}
	other := int64(2)
	for name, tc := range map[string]struct {
		rows []store.Finding
		oid  string
		want bool
	}{
		"changed":                          {[]store.Finding{f}, "new", true},
		"unchanged":                        {[]store.Finding{f}, "old", false},
		"seen since, unchanged since then": {[]store.Finding{f, row(2, oid("new"), &of, "z()")}, "new", false},
		"seen since, back to the first":    {[]store.Finding{f, row(2, oid("new"), &of, "z()")}, "old", true},
		"seen since without a blob id":     {[]store.Finding{f, row(2, nil, &of, "x()")}, "old", true},
		// Its line is in a repeat that names another row it overlaps too.
		"seen since as another's repeat": {[]store.Finding{f, row(2, oid("new"), &other, "y()")}, "new", false},
		"repeated now":                   {[]store.Finding{f, row(now, oid("new"), &of, "z()")}, "new", false},
		"its line found now":             {[]store.Finding{f, row(now, nil, nil, "y()")}, "new", false},
		"another line found now":         {[]store.Finding{f, row(now, oid("new"), nil, "z()")}, "new", true},
	} {
		if got := missed(f, tc.rows, now, tc.oid); got != tc.want {
			t.Errorf("%s: missed = %v, want %v", name, got, tc.want)
		}
	}
}

// A scan that replaces one whose commit is gone checks its own commit.
func TestReplacingScanResolves(t *testing.T) {
	e := newEnv(t, 3) // the profile and two chunks
	repo := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	first := e.lastScan("t1", "PRJ", "a")
	if first.Status != store.ScanCompleted {
		t.Fatalf("scan 1 = %+v, want completed", first)
	}

	// Day 2's scan sees the line still there and is left running.
	for name, body := range goFiles(5) {
		if name != "f01.go" {
			e.commit(repo, name, body)
		}
	}
	e.runDay(e.runner(), tm, day2)
	if s := e.lastScan("t1", "PRJ", "a"); s.ID == first.ID || s.Status != store.ScanRunning {
		t.Fatalf("scan 2 = %+v, want running", s)
	}
	if err := e.git.Remove(gitrepo.Repo{Team: "t1", Project: "PRJ", Slug: "a"}); err != nil {
		t.Fatal(err)
	}
	e.commit(repo, "f01.go", "package main\n")
	e.runDay(e.runner(), tm, day3)

	third := e.lastScan("t1", "PRJ", "a")
	rows, err := store.ScanFindings(t.Context(), e.db, first.ID)
	if err != nil || len(rows) != 1 || rows[0].ResolvedScanID == nil || *rows[0].ResolvedScanID != third.ID {
		t.Errorf("scan 1's findings = %+v, %v; want resolved by scan %d", rows, err, third.ID)
	}
}
