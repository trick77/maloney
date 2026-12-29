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
