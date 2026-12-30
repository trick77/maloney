package evals

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// anyRun is a small whole report.
func anyRun(t *testing.T, model string) Report {
	t.Helper()
	cases := []Case{toy()}
	r, err := Record(t.Context(), options(fakeAsker{cases: cases}), cases, model, "high")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func day(t *testing.T, s string) time.Time {
	t.Helper()
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// A name is one of results/: it loads as the run it was, and leaves out the
// numbers taken there.
func TestDir_writeNames(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "data", "evals")
	d := NewDir(path)
	if err := d.Prepare(); err != nil {
		t.Fatal(err)
	}
	if got := names(t, path); len(got) != 0 {
		t.Fatalf("Prepare left %v", got)
	}
	for _, tc := range []struct{ model, day, want string }{
		{"m", "2027-01-02", "2027-01-02-m-high.json"},
		{"m", "2027-01-02", "2027-01-02-m-high-2.json"},
		{"m", "2027-01-03", "2027-01-03-m-high.json"},
		{"vendor/größe m:1", "2027-01-02", "2027-01-02-vendor-gr--e-m-1-high.json"},
		{"vendor-gr--e m 1", "2027-01-02", "2027-01-02-vendor-gr--e-m-1-high-2.json"},
		{"mimo-v2.6-pro", "2026-12-29", "2026-12-29-mimo-v2.6-pro-high-6.json"},
	} {
		r := anyRun(t, tc.model)
		got, err := d.Write(r, day(t, tc.day))
		if err != nil || got != tc.want {
			t.Errorf("Write(%s, %s) = %q, %v; want %q", tc.model, tc.day, got, err, tc.want)
			continue
		}
		raw, err := os.ReadFile(filepath.Join(path, got)) //nolint:gosec // G304: the test's own temp file
		if err != nil {
			t.Fatal(err)
		}
		if run, err := loadRun(got, raw); err != nil || run.Model != tc.model || run.Date.Format(time.DateOnly) != tc.day {
			t.Errorf("%s loads as %s of %s, %v", got, run.Model, run.Date, err)
		}
	}
	// The number after the highest, not the first free one: a removed run's
	// name is not given again.
	if err := os.Remove(filepath.Join(path, "2027-01-02-m-high.json")); err != nil {
		t.Fatal(err)
	}
	if got, err := d.Write(anyRun(t, "m"), day(t, "2027-01-02")); err != nil || got != "2027-01-02-m-high-3.json" {
		t.Errorf("after a removal %q, %v", got, err)
	}
}

// Runs that end together keep a file each.
func TestDir_writeTogether(t *testing.T) {
	t.Parallel()
	const runs = 12
	path := t.TempDir()
	r, of := anyRun(t, "m"), day(t, "2027-01-02")
	got := make(chan string, runs)
	for range runs {
		go func() {
			name, err := NewDir(path).Write(r, of)
			if err != nil {
				name = err.Error()
			}
			got <- name
		}()
	}
	var written []string
	for range runs {
		written = append(written, <-got)
	}
	slices.Sort(written)
	if files := names(t, path); len(slices.Compact(slices.Clone(written))) != runs || !slices.Equal(files, written) {
		t.Errorf("wrote %v, the directory has %v", written, files)
	}
}

// What cannot be written is told without the path.
func TestDir_unwritable(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "secretplace")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d := NewDir(filepath.Join(file, "evals"))
	_, errW := d.Write(anyRun(t, "m"), day(t, "2027-01-02"))
	for _, err := range []error{d.Prepare(), errW} {
		if err == nil || strings.Contains(fmt.Sprint(err), "secretplace") {
			t.Errorf("error %v", err)
		}
	}
}
