package evals

import (
	"cmp"
	"maps"
	"os"
	"regexp"
	"slices"
	"testing"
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
		if r.Cases[0].Chunks[0].Rates == nil {
			// From before the rates: the answers have it.
			for _, c := range r.Cases {
				s := c.Chunks[0].Samples[0]
				got.Seeded, got.Caught = got.Seeded+s.Seeded, got.Caught+len(s.Caught)
				got.CriticalExpected, got.CriticalCaught = got.CriticalExpected+s.CriticalExpected, got.CriticalCaught+len(s.CriticalCaught)
			}
		}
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

func TestCorpusVersion(t *testing.T) {
	t.Parallel()
	a, errA := CorpusVersion()
	b, errB := CorpusVersion()
	if a != b || !regexp.MustCompile(`^[0-9a-f]{10}$`).MatchString(a) || errA != nil || errB != nil {
		t.Errorf("version %q, then %q; %v, %v", a, b, errA, errB)
	}
}

func TestOtherCorpus(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, corpus string
		cases        int
		want         bool
	}{
		{"same version", "v", 3, false},
		{"same version, a few cases of it", "v", 1, false},
		{"other version", "w", 3, true},
		{"no version, other count", "", 2, true},
		{"no version, same count", "", 3, false},
	} {
		r := StoredRun{Report: Report{Corpus: tc.corpus, Cases: make([]CaseResult, tc.cases)}}
		if got := r.OtherCorpus("v", 3); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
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
