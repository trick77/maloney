package evals

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// drawn is a sample as rates reads it.
func drawn(scanned, judged llm.Outcome, caught, critical []string) Sample {
	return Sample{Scan: CallStat{Outcome: scanned.String()}, Judge: &CallStat{Outcome: judged.String()},
		Caught: caught, CriticalCaught: critical}
}

func TestRates(t *testing.T) {
	t.Parallel()
	ok, failed := llm.OutcomeOK, llm.OutcomeTimedOut
	crit := []string{"crit"}
	both := drawn(ok, ok, []string{"crit", "minor"}, crit)
	lowered := drawn(ok, ok, crit, nil)
	nothing := drawn(ok, ok, nil, nil)
	unjudged, judgeFailed := drawn(ok, ok, crit, nil), drawn(ok, failed, crit, nil)
	unjudged.Unjudged, judgeFailed.Unjudged = 1, 1
	fillerOnly := drawn(ok, failed, crit, crit)
	fillerOnly.FillerUnjudged = 1
	for _, tc := range []struct {
		name    string
		samples []Sample
		want    []Rate
	}{
		{"one answer has no union", []Sample{both},
			[]Rate{{ID: "crit", Caught: Share{1, 1}, Critical: &Share{1, 1}}, {ID: "minor", Caught: Share{1, 1}}}},
		// minor, caught by one of four, is in three of the six pairs.
		{"four answers", []Sample{both, lowered, nothing, nothing},
			[]Rate{{ID: "crit", Caught: Share{2, 4}, Critical: &Share{1, 4}, UnionOfTwo: &Share{5, 6}},
				{ID: "minor", Caught: Share{1, 4}, UnionOfTwo: &Share{3, 6}}}},
		{"never caught", []Sample{nothing, nothing},
			[]Rate{{ID: "crit", Caught: Share{0, 2}, Critical: &Share{0, 2}, UnionOfTwo: &Share{0, 1}},
				{ID: "minor", Caught: Share{0, 2}, UnionOfTwo: &Share{0, 1}}}},
		{"no answer is no miss", []Sample{both, drawn(failed, ok, nil, nil)},
			[]Rate{{ID: "crit", Caught: Share{1, 1}, Critical: &Share{1, 1}}, {ID: "minor", Caught: Share{1, 1}}}},
		{"no verdict is no lower verdict", []Sample{both, judgeFailed, unjudged},
			[]Rate{{ID: "crit", Caught: Share{3, 3}, Critical: &Share{1, 1}, UnionOfTwo: &Share{3, 3}},
				{ID: "minor", Caught: Share{1, 3}, UnionOfTwo: &Share{2, 3}}}},
		{"a judge that failed on filler alone counts", []Sample{fillerOnly},
			[]Rate{{ID: "crit", Caught: Share{1, 1}, Critical: &Share{1, 1}}, {ID: "minor", Caught: Share{0, 1}}}},
	} {
		if got := rates(toy(), tc.samples); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// everyOther finds nothing in every second scan.
type everyOther struct {
	fakeAsker
	mu    sync.Mutex
	scans int
}

func (e *everyOther) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	if schema.Name == scan.SchemaName {
		e.mu.Lock()
		e.scans++
		n := e.scans
		e.mu.Unlock()
		if n%2 == 0 {
			return `{"findings": []}`, llm.CallCost{Answered: true}, llm.OutcomeOK, nil
		}
	}
	return e.fakeAsker.Ask(ctx, system, user, schema)
}

func TestRun_samples(t *testing.T) {
	t.Parallel()
	c := toy()
	c.Expected[0].Headline, c.Expected[1].Headline = "crit", "minor"
	asker := &everyOther{fakeAsker: fakeAsker{cases: []Case{c}, allCritical: true}}
	opt := options(asker)
	opt.Samples = 3
	r, err := Run(t.Context(), opt, []Case{c})
	if err != nil {
		t.Fatal(err)
	}
	ch := r.Cases[0].Chunks[0]
	if asker.scans != 3 || len(ch.Samples) != 3 || r.Samples != 3 {
		t.Fatalf("%d scans, %d samples, want 3", asker.scans, len(ch.Samples))
	}
	for i, wantFalse := range []int{1, 0, 1} {
		s := ch.Samples[i]
		if s.CriticalFalse != wantFalse || (s.Judge != nil) != (i != 1) {
			t.Errorf("sample %d: %d false critical, judge %+v", i, s.CriticalFalse, s.Judge)
		}
	}
	tt := r.Totals
	if tt.Caught != 4 || tt.Seeded != 6 || tt.CriticalCaught != 2 || tt.CriticalExpected != 3 || tt.CriticalFalse != 2 ||
		tt.UnionOfTwo == nil || *tt.UnionOfTwo != (Share{6, 6}) || tt.Alone != 2 {
		t.Errorf("totals %+v, union %+v", tt, tt.UnionOfTwo)
	}
	if err := r.ErrWrong(); err == nil || !strings.Contains(err.Error(), "toy (answer 2): missed crit, minor") {
		t.Errorf("wrong %v, want the second answer named", err)
	}
	var out strings.Builder
	r.Write(&out)
	for _, want := range []string{"rate toy: crit caught 2 of 3 (67%), critical 2 of 3 (67%), union of two 3 of 3 (100%)",
		"false critical toy: 1 0 1", "union of two answers: 6 of 6 (100%)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestRun_oneSampleHasNoUnion(t *testing.T) {
	t.Parallel()
	c := toy()
	r, err := Run(t.Context(), options(fakeAsker{cases: []Case{c}}), []Case{c})
	if err != nil {
		t.Fatal(err)
	}
	if r.Samples != 1 || r.Totals.UnionOfTwo != nil || r.Totals.Seeded != len(c.Expected) {
		t.Errorf("samples %d, totals %+v", r.Samples, r.Totals)
	}
}
