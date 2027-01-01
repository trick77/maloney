package evals

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/llm"
)

// anyRun is a small whole report.
func anyRun(t *testing.T, model string) Report {
	t.Helper()
	cases := []Case{toy()}
	r, err := Record(t.Context(), options(fakeAsker{cases: cases}), cases, SetInvented, model, "high")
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

// recorded is what d has beside the shipped runs: the ids, and the unreadable
// files as "name: reason".
func recorded(t *testing.T, d *Dir) (local, unreadable []string, copies int) {
	t.Helper()
	rec, err := d.Recorded()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSortedFunc(rec.Runs, newestFirst) {
		t.Error("not newest first")
	}
	var ids, embedded []string
	for _, r := range rec.Runs {
		if r.Local {
			local = append(local, r.ID)
		} else {
			ids = append(ids, r.ID)
		}
	}
	for _, r := range storedRuns(t) {
		embedded = append(embedded, r.ID)
	}
	if !slices.Equal(ids, embedded) {
		t.Errorf("shipped ids %v, want %v", ids, embedded)
	}
	for _, u := range rec.Unreadable {
		unreadable = append(unreadable, u.Name+": "+u.Reason)
	}
	return local, unreadable, rec.Copies
}

func put(t *testing.T, dir, name string, content []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A new, a changed and a removed file show at the next read, and nothing of
// them is kept afterwards.
func TestDir_recordedFollowsTheFiles(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "evals")
	d := NewDir(path)
	none := func(when string) {
		t.Helper()
		if local, unreadable, copies := recorded(t, d); len(local)+len(unreadable)+copies+len(d.parsed) != 0 {
			t.Errorf("%s: %v, %v, %d copies, %d kept", when, local, unreadable, copies, len(d.parsed))
		}
	}
	none("without a directory")

	// Another process writes.
	if err := NewDir(path).Prepare(); err != nil {
		t.Fatal(err)
	}
	none("with an empty directory")
	name, err := NewDir(path).Write(anyRun(t, "m"), day(t, "2026-12-30"))
	if err != nil {
		t.Fatal(err)
	}
	const id = "instance-2026-12-30-m-high"
	if local, _, _ := recorded(t, d); !slices.Equal(local, []string{id}) {
		t.Errorf("after a run %v", local)
	}
	// Later on others come and go: the id stays.
	if _, err := NewDir(path).Write(anyRun(t, "other"), day(t, "2026-12-30")); err != nil {
		t.Fatal(err)
	}
	if local, _, _ := recorded(t, d); !slices.Contains(local, id) || len(local) != 2 {
		t.Errorf("after a second run %v", local)
	}

	// The same size and the same time, other bytes.
	file := filepath.Join(path, name)
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	put(t, path, name, bytes.ReplaceAll(raw, []byte(`"Caught": 1`), []byte(`"Caught": 0`)))
	if err := os.Chtimes(file, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if local, unreadable, _ := recorded(t, d); len(local) != 1 || len(unreadable) != 1 {
		t.Errorf("after a change %v, %v", local, unreadable)
	}
	put(t, path, name, raw)
	if local, unreadable, _ := recorded(t, d); len(local) != 2 || len(unreadable) != 0 {
		t.Errorf("after the change back %v, %v", local, unreadable)
	}

	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if local, _, _ := recorded(t, d); slices.Contains(local, id) || len(d.parsed) != 1 {
		t.Errorf("after a removal %v, %d kept", local, len(d.parsed))
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	none("after the directory went")
	// A file where the directory was: said, and nothing older in its place.
	put(t, filepath.Dir(path), "evals", nil)
	if local, unreadable, _ := recorded(t, d); len(local) != 0 || len(unreadable) != 1 || !strings.HasPrefix(unreadable[0], "evals/: ") ||
		strings.Contains(unreadable[0], filepath.Dir(path)) {
		t.Errorf("with a broken directory %v, %v", local, unreadable)
	}
}

// What is no run is named with its reason and leaves the others alone; a run
// being written is not there yet; one that ships too counts as shipped.
func TestDir_recordedOddFiles(t *testing.T) {
	t.Parallel()
	path := t.TempDir()
	d := NewDir(path)
	good, err := d.Write(anyRun(t, "m"), day(t, "2026-12-30"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(path, good)) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	of := storedRuns(t)[0]
	put(t, path, "copied-by-hand.json", of.Raw)
	put(t, path, ".2026-12-30-m-high-2.json.tmp", raw[:len(raw)/2])
	put(t, path, "notes.txt", []byte("no result"))
	put(t, path, "2026-12-30-m-high-3.json", raw[:len(raw)/2])
	put(t, path, "2026-12-30-other-high.json", raw)
	put(t, path, "2026-12-30-m-high-4.json", []byte(`{"Model": "m", "Effort": "high"}`))
	put(t, path, "2026-12-30-m-high-5.json", bytes.Replace(raw, []byte(`"Extra": 0,
  "CategoryMisses": 0,
  "Repeats": 0`), []byte(`"Extra": 4,
  "CategoryMisses": 0,
  "Repeats": 0`), 1))
	if err := os.Mkdir(filepath.Join(path, "dir.json"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(path, "link.json")); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time from what was kept
		local, unreadable, copies := recorded(t, d)
		if !slices.Equal(local, []string{"instance-2026-12-30-m-high"}) || copies != 1 {
			t.Errorf("runs %v, %d copies", local, copies)
		}
		want := []string{"2026-12-30-m-high-3.json: unexpected end of JSON input", "2026-12-30-m-high-4.json: no eval result: model, effort, samples or cases are missing",
			"2026-12-30-m-high-5.json: the cases do not add up to the totals", "2026-12-30-other-high.json: the name lacks the report's model and effort, m-high",
			"dir.json: not a regular file", "link.json: not a regular file"}
		if !slices.Equal(unreadable, want) {
			t.Errorf("unreadable\n%s\nwant\n%s", strings.Join(unreadable, "\n"), strings.Join(want, "\n"))
		}
	}
}

// Read while runs are written, every run is seen whole or not at all.
func TestDir_recordedWhileWriting(t *testing.T) {
	t.Parallel()
	const runs = 20
	path := t.TempDir()
	r, of := anyRun(t, "m"), day(t, "2026-12-30")
	done := make(chan error, 1)
	go func() {
		for range runs {
			if _, err := NewDir(path).Write(r, of); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	d, seen := NewDir(path), 0
	for writing := true; writing; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			writing = false
		default:
		}
		local, unreadable, _ := recorded(t, d)
		if len(unreadable) != 0 || len(local) < seen {
			t.Fatalf("%d runs after %d, unreadable %v", len(local), seen, unreadable)
		}
		seen = len(local)
	}
	if seen != runs {
		t.Errorf("%d of %d runs seen", seen, runs)
	}
}

func TestNewest(t *testing.T) {
	t.Parallel()
	run := func(day string, local bool, corpus string) StoredRun {
		d, _ := time.Parse(time.DateOnly, day)
		return StoredRun{Date: d, Number: 1, Local: local, Report: Report{Corpus: corpus, Prompts: "p"}}
	}
	advisories := func(r StoredRun) StoredRun {
		r.Set = string(SetReal)
		return r
	}
	for _, tc := range []struct {
		name string
		runs []StoredRun
		want int
	}{
		{"an invented run before a real one of this state", []StoredRun{advisories(run("2027-01-03", true, "c")), run("2027-01-02", true, "old"), run("2027-01-01", false, "old")}, 1},
		{"the invented run of this state", []StoredRun{advisories(run("2027-01-03", true, "c")), run("2027-01-02", true, "old"), run("2027-01-01", false, "c")}, 2},
		{"a real run when there is no other", []StoredRun{advisories(run("2027-01-03", true, "old")), advisories(run("2027-01-02", false, "c"))}, 1},
		{"made here before a newer shipped one", []StoredRun{run("2027-01-03", true, "old"), run("2027-01-02", false, "c"), run("2027-01-01", true, "c")}, 2},
		{"shipped when those made here are of another state", []StoredRun{run("2027-01-03", true, "old"), run("2027-01-02", false, ""), run("2027-01-01", false, "c")}, 2},
		{"the newest when none is of this state", []StoredRun{run("2027-01-03", true, "old"), run("2027-01-02", false, "")}, 0},
	} {
		if got := Newest(tc.runs, "c", "p"); got != tc.want {
			t.Errorf("%s: run %d, want %d", tc.name, got, tc.want)
		}
	}
}

// scanned is a report of 30 cases asked five times each, answered of them.
func scanned(answered int) Report {
	r := Report{Samples: 5, Corpus: "c", Prompts: "p"}
	for i := range 150 {
		if i%5 == 0 {
			r.Cases = append(r.Cases, CaseResult{Chunks: []ChunkResult{{}}})
		}
		outcome := llm.OutcomeOK
		if i >= answered {
			outcome = llm.OutcomeTimedOut
		}
		ch := &r.Cases[i/5].Chunks[0]
		ch.Samples = append(ch.Samples, Sample{Scan: CallStat{Outcome: outcome.String()}})
	}
	return r
}

func TestComplete(t *testing.T) {
	t.Parallel()
	for answered, want := range map[int]struct {
		complete bool
		line     string
	}{0: {false, "0 of 150 scans answered"}, 134: {false, "134 of 150 scans answered"}, 135: {true, "135 of 150 scans answered"}, 150: {true, ""}} {
		r := scanned(answered)
		if r.Complete() != want.complete || r.Unanswered() != want.line {
			t.Errorf("%d answered: complete %v, %q", answered, r.Complete(), r.Unanswered())
		}
		// Never the one shown unasked, wherever it comes from.
		for _, local := range []bool{true, false} {
			runs := []StoredRun{{Report: r, Local: local}, {Report: scanned(150)}}
			if got := Newest(runs, "c", "p"); (got == 0) != want.complete {
				t.Errorf("%d answered, local %v: run %d is shown", answered, local, got)
			}
			if got := Newest(runs, "other", "p"); (got == 0) != want.complete {
				t.Errorf("%d answered, local %v, another state: run %d is shown", answered, local, got)
			}
		}
	}
	if got := Newest([]StoredRun{{Report: scanned(3)}}, "c", "p"); got != -1 {
		t.Errorf("run %d of an incomplete one alone", got)
	}
	// An answer the file lacks was asked for all the same.
	r := scanned(150)
	r.Cases[0].Chunks[0].Samples = r.Cases[0].Chunks[0].Samples[:3]
	if got := r.Unanswered(); got != "148 of 150 scans answered" {
		t.Errorf("two answers not in the file: %q", got)
	}
	// No outcome on record: nothing is said.
	r = scanned(3)
	r.Cases[7].Chunks[0].Samples[1].Scan.Outcome = ""
	if !r.Complete() || r.Unanswered() != "" {
		t.Errorf("without an outcome: complete %v, %q", r.Complete(), r.Unanswered())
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
