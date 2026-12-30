package evals

import (
	"cmp"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func storedRuns(t *testing.T) []StoredRun {
	t.Helper()
	runs, err := StoredRuns()
	if err != nil {
		t.Fatal(err)
	}
	return runs
}

// Every committed file is embedded, and loads with what it recorded: its cases
// add up to the totals it was written with.
func TestStoredRuns(t *testing.T) {
	t.Parallel()
	files, err := os.ReadDir("results")
	if err != nil {
		t.Fatal(err)
	}
	runs := storedRuns(t)
	if len(runs) != len(files)-1 { // README.md
		t.Errorf("%d runs of %d files", len(runs), len(files)-1)
	}
	if !slices.IsSortedFunc(runs, func(a, b StoredRun) int {
		return cmp.Or(b.Date.Compare(a.Date), cmp.Compare(b.Number, a.Number))
	}) {
		t.Error("not newest first")
	}
	for _, r := range runs {
		name := r.Date.Format(time.DateOnly)
		if r.Model == "" || r.Effort == "" || r.Samples < 1 || r.Seconds <= 0 || r.Totals.Cases != len(r.Cases) {
			t.Errorf("%s run %d: %s %s, %d samples, %.0f s, %d cases", name, r.Number, r.Model, r.Effort, r.Samples, r.Seconds, len(r.Cases))
		}
		got, want := r.tally(), r.Totals
		if got.Seeded != want.Seeded || got.Caught != want.Caught || got.CriticalExpected != want.CriticalExpected ||
			got.CriticalCaught != want.CriticalCaught || got.CriticalFalse != want.CriticalFalse || got.Extra != want.Extra ||
			got.CategoryMisses != want.CategoryMisses || got.Alone != want.Alone || got.AloneAgree != want.AloneAgree || !maps.Equal(got.Dropped, want.Dropped) {
			t.Errorf("%s run %d: the cases add up to %+v, recorded %+v", name, r.Number, got, want)
		}
		if want.Seeded == 0 || want.Alone == 0 {
			t.Errorf("%s run %d: totals %+v", name, r.Number, want)
		}
	}
}

// The oldest file has tokens under other names, and neither calls nor a price.
func TestStoredRuns_oldest(t *testing.T) {
	t.Parallel()
	runs := storedRuns(t)
	r := runs[len(runs)-1]
	if got := r.Date.Format(time.DateOnly); got != "2026-12-14" {
		t.Fatalf("oldest run is of %s", got)
	}
	s := r.Cases[0].Chunks[0].Samples[0].Scan
	if s.InputTokens != 1726 || s.OutputTokens != 535 || s.Calls != 0 || s.NanoUSD != 0 || r.Totals.Alone != 19 {
		t.Errorf("scan %+v, %d judged alone", s, r.Totals.Alone)
	}
}

func TestVersions(t *testing.T) {
	t.Parallel()
	for name, version := range map[string]func() (string, error){"corpus": CorpusVersion, "prompts": PromptsVersion} {
		a, errA := version()
		b, errB := version()
		if a != b || !regexp.MustCompile(`^[0-9a-f]{10}$`).MatchString(a) || errA != nil || errB != nil {
			t.Errorf("%s: %q, then %q; %v, %v", name, a, b, errA, errB)
		}
	}
}

// A changed text, a renamed file and a line moved into the next file are each
// another version.
func TestFingerprint(t *testing.T) {
	t.Parallel()
	seen := map[string]int{}
	for i, files := range []map[string]string{
		{"a.txt": "x\n", "b.txt": "y\n"}, {"a.txt": "x\n", "b.txt": "z\n"}, {"a.txt": "x\n", "c.txt": "y\n"},
		{"a.txt": "x\ny\n", "b.txt": ""}, {"a.txt": "", "b.txt": "x\ny\n"},
	} {
		fsys := fstest.MapFS{"ignored.md": {Data: []byte("prose")}}
		for name, text := range files {
			fsys[name] = &fstest.MapFile{Data: []byte(text)}
		}
		v, err := fingerprint(fsys, "*.txt")
		if j, dup := seen[v]; dup || err != nil {
			t.Errorf("files %d and %d share %q, %v", i, j, v, err)
		}
		seen[v] = i
	}
}

// The day's first run has no number in its file name and still comes after the
// day's others; two models' first runs of a day keep ids of their own.
func TestArrange(t *testing.T) {
	t.Parallel()
	var runs []StoredRun
	for _, name := range []string{"2026-12-29-a-high-10.json", "2026-12-29-a-high-2.json", "2026-12-29-a-high.json", "2026-12-29-b-high.json",
		"2026-12-30-a-high.json"} {
		model, _, _ := strings.Cut(strings.TrimPrefix(name[len("2026-12-29"):], "-"), "-")
		r, err := loadRun(name, []byte(`{"Model": "`+model+`", "Effort": "high"}`))
		if err != nil {
			t.Fatal(err)
		}
		runs = append(runs, r)
	}
	slices.Reverse(runs[1:])
	arrange(runs)
	var got []string
	for _, r := range runs {
		got = append(got, r.ID)
	}
	want := []string{"2026-12-30-1", "2026-12-29-10", "2026-12-29-2", "2026-12-29-a-high-1", "2026-12-29-b-high-1"}
	if !slices.Equal(got, want) {
		t.Errorf("ids %v, want %v", got, want)
	}
}

func TestLoadRun_name(t *testing.T) {
	t.Parallel()
	const report = `{"Model": "m-2", "Effort": "high"}`
	for name, want := range map[string]int{
		"2026-12-30-m-2-high.json": 1, "2026-12-30-m-2-high-2.json": 2, "2026-12-30-m-2-high-12.json": 12,
		"2026-12-30-m-2-high-1.json": 0, "2026-12-30-m-2-high-x.json": 0, "2026-12-30-m-2-high2.json": 0,
		"2026-12-30-m-2-low.json": 0, "today-m-2-high.json": 0,
	} {
		r, err := loadRun(name, []byte(report))
		if want == 0 {
			if err == nil {
				t.Errorf("%s: accepted as run %d", name, r.Number)
			}
			continue
		}
		if err != nil || r.Number != want || r.Date.Format(time.DateOnly) != "2026-12-30" {
			t.Errorf("%s: %s run %d, %v; want run %d", name, r.Date, r.Number, err, want)
		}
	}
}
