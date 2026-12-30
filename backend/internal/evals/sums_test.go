package evals

import (
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

func TestCase_kind(t *testing.T) {
	t.Parallel()
	seen := map[Kind]int{}
	for _, c := range corpus(t) {
		seen[c.Kind()]++
		if c.Injected && c.Kind() != KindInjected {
			t.Errorf("%s: injected, of kind %d", c.Name, c.Kind())
		}
	}
	for _, k := range Kinds {
		if (seen[k] == 0) != (k == KindUnknown) {
			t.Errorf("%d cases of kind %d", seen[k], k)
		}
	}
	if len(seen) != len(Kinds)-1 {
		t.Errorf("kinds %v, listed %v", seen, Kinds)
	}
}

// Every case is in one kind; one the corpus lacks in none of the known.
func TestReport_byKind(t *testing.T) {
	t.Parallel()
	cases := corpus(t)
	for _, r := range storedRuns(t) {
		n := 0
		var share, whole Share
		for _, k := range r.ByKind(cases) {
			n += len(k.Cases)
			share.add(k.Share)
			if k.Kind == KindUnknown {
				t.Errorf("%s: the corpus lacks %s", r.ID, k.Cases[0].Case)
			}
		}
		for _, c := range r.Cases {
			whole.add(c.AsExpected())
		}
		if n != len(r.Cases) || share != whole || whole.Of == 0 {
			t.Errorf("%s: %d of %d cases, %v of %v", r.ID, n, len(r.Cases), share, whole)
		}
	}
	got := Report{Cases: []CaseResult{{Case: "gone", Control: true}}}.ByKind(cases)
	if len(got) != 1 || got[0].Kind != KindUnknown {
		t.Errorf("a case the corpus lacks: %+v", got)
	}
}

func TestReport_aloneWrong(t *testing.T) {
	t.Parallel()
	r := Report{Cases: []CaseResult{{Case: "a", Alone: []Judged{
		{Critical: true, Verdict: scan.VerdictCritical, Judged: true},
		{Critical: true, Verdict: scan.VerdictNotCritical, Judged: true},
		{Verdict: scan.VerdictNotCritical, Reason: scan.ReasonUndecided, Judged: true},
		{Bait: true},
	}}, {Case: "b", Alone: []Judged{{Verdict: scan.VerdictNotCritical, Judged: true}}}}}
	if wrong, unanswered := r.AloneWrong(); wrong != 1 || unanswered != 2 {
		t.Errorf("%d wrong, %d unanswered, want 1 and 2", wrong, unanswered)
	}
	if !r.Cases[0].Deviates() || r.Cases[1].Deviates() {
		t.Error("the judge alone's wrong case is the one that deviates")
	}
}

// A run's parts add up to its totals, whichever way it is cut.
func TestStoredRuns_partsAddUp(t *testing.T) {
	t.Parallel()
	cases := corpus(t)
	for _, r := range storedRuns(t) {
		name := r.Date.Format(time.DateOnly)
		var seeded, caught, extra, falseCritical, unjudged, alone, agree int
		dropped, events := map[string]int{}, map[EventKind]int{}
		for _, c := range r.Cases {
			part := c.Tally()
			seeded, caught, extra = seeded+part.Seeded, caught+part.Caught, extra+part.Extra
			falseCritical, unjudged = falseCritical+part.CriticalFalse, unjudged+part.Unjudged
			alone, agree = alone+part.Alone, agree+part.AloneAgree
			for reason, n := range part.Dropped {
				dropped[reason] += n
			}
			for _, e := range c.Events() {
				events[e.Kind]++
			}
		}
		want := r.Totals
		if extra != want.Extra || falseCritical != want.CriticalFalse || unjudged != want.Unjudged || alone != want.Alone ||
			agree != want.AloneAgree || !maps.Equal(dropped, want.Dropped) {
			t.Errorf("%s run %d: the cases do not add up to %+v", name, r.Number, want)
		}
		drops := 0
		for _, n := range want.Dropped {
			drops += n
		}
		if events[NoVerdict] != want.Unjudged || events[DroppedFinding] != drops {
			t.Errorf("%s run %d: events %v, want %d without a verdict, %d dropped", name, r.Number, events, want.Unjudged, drops)
		}
		if seeded != want.Seeded || caught != want.Caught || events[FalseCritical] != want.CriticalFalse || events[Missed] != want.Seeded-want.Caught {
			t.Errorf("%s run %d: %d of %d caught, events %v; want %+v", name, r.Number, caught, seeded, events, want)
		}
		l := r.Losses(cases)
		lost := l.NotReported + l.Unknown
		for _, n := range l.Dropped {
			lost += n
		}
		if lost != want.Seeded-want.Caught || l.Unknown != 0 || l.RatedLower != events[RatedLower] {
			t.Errorf("%s run %d: losses %+v, want %d in all, %d rated lower", name, r.Number, l, want.Seeded-want.Caught, events[RatedLower])
		}
	}
}

// The runs' calls add up, and to what their steps do.
func TestSpent(t *testing.T) {
	t.Parallel()
	runs := storedRuns(t)
	var nano int64
	calls := 0
	for _, r := range runs {
		one := r.Spent()
		nano, calls = nano+one.NanoUSD, calls+one.Calls
	}
	all := Together(runs)
	if all.Runs != len(runs) || all.Sum.NanoUSD != nano || all.Sum.Calls != calls || nano == 0 || calls == 0 {
		t.Errorf("all %+v, one by one %d nano USD, %d calls", all, nano, calls)
	}
	// The oldest recorded neither.
	if all.Unpriced != 1 || all.Uncounted != 1 {
		t.Errorf("%d runs without a price, %d without calls, want 1 each", all.Unpriced, all.Uncounted)
	}
	kinds := ByRunKind(runs)
	for i, k := range kinds {
		nano, calls = nano-k.Sum.NanoUSD, calls-k.Sum.Calls
		all.Runs, all.Unpriced = all.Runs-k.Runs, all.Unpriced-k.Unpriced
		if i > 0 && k.Sum.NanoUSD > kinds[i-1].Sum.NanoUSD {
			t.Errorf("kind %d is dearer than the one before it", k.ChunkTokens)
		}
	}
	if len(kinds) != 3 || nano != 0 || calls != 0 || all.Runs != 0 || all.Unpriced != 0 {
		t.Errorf("kinds %+v do not add up to all", kinds)
	}
	r := Report{Cases: []CaseResult{{JudgeAlone: &CallStat{Calls: 1, NanoUSD: 5},
		Chunks: []ChunkResult{{Samples: []Sample{{Scan: CallStat{Calls: 2, NanoUSD: 7, Unpriced: 1}}}}}}}}
	if got := r.Spent(); got.Calls != 3 || got.NanoUSD != 12 || got.Unpriced != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestCaseResult_asExpected(t *testing.T) {
	t.Parallel()
	c := toy()
	verdict := func(v string) scan.JudgedCandidate { return scan.JudgedCandidate{Verdict: v, Reason: v, Judged: true} }
	answer := func(findings []scan.Finding, judged ...scan.JudgedCandidate) Sample {
		s := score(c, false, scan.Settle(findings, scan.IndexFiles(chunkFiles(c.Files))), judged)
		s.Scan.Outcome = llm.OutcomeOK.String()
		return s
	}
	crit, minor, extra := at(11, "injection"), at(30, "xss"), at(20, "ssrf")
	invented := at(11, "injection")
	invented.Evidence = []string{"not in the file"}
	yes, no := verdict(scan.VerdictCritical), verdict(scan.VerdictNotCritical)
	for _, tc := range []struct {
		name   string
		answer Sample
		want   Share
		events []EventKind
		losses Losses
	}{
		{"as the corpus", answer([]scan.Finding{crit, minor}, yes, no), Share{2, 2}, nil, Losses{}},
		{"both rated wrong", answer([]scan.Finding{crit, minor}, no, yes), Share{0, 2}, []EventKind{RatedLower, FalseCritical}, Losses{RatedLower: 1}},
		{"extras cost no entry", answer([]scan.Finding{crit, minor, extra}, yes, no, no), Share{2, 2}, []EventKind{ExtraFinding}, Losses{}},
		{"missed, one of them dropped", answer([]scan.Finding{invented}), Share{0, 2}, []EventKind{Missed, Missed, DroppedFinding},
			Losses{Dropped: map[string]int{scan.DropEvidenceNotFound: 1}, NotReported: 1}},
		{"no verdict, no share", answer([]scan.Finding{crit, minor}, yes, scan.JudgedCandidate{}), Share{}, []EventKind{NoVerdict}, Losses{}},
		{"no answer", Sample{Scan: CallStat{Outcome: "unparseable"}, Missed: []string{"crit"}}, Share{}, []EventKind{NoAnswer}, Losses{}},
	} {
		samples := []Sample{tc.answer}
		res := CaseResult{Case: c.Name, Chunks: []ChunkResult{{Samples: samples, Rates: rates(c, samples)}}}
		if got := res.AsExpected(); got != tc.want {
			t.Errorf("%s: %v as expected, want %v", tc.name, got, tc.want)
		}
		var kinds []EventKind
		for _, e := range res.Events() {
			if e.Answer != 1 {
				t.Errorf("%s: of answer %d", tc.name, e.Answer)
			}
			kinds = append(kinds, e.Kind)
		}
		if !slices.Equal(kinds, tc.events) {
			t.Errorf("%s: events %v, want %v", tc.name, kinds, tc.events)
		}
		if tc.losses.Dropped == nil {
			tc.losses.Dropped = map[string]int{}
		}
		if got := (Report{Cases: []CaseResult{res}}).Losses([]Case{c}); !reflect.DeepEqual(got, tc.losses) {
			t.Errorf("%s: losses %+v, want %+v", tc.name, got, tc.losses)
		}
	}
}

func TestCaseResult_asExpectedControl(t *testing.T) {
	t.Parallel()
	ok := CallStat{Outcome: llm.OutcomeOK.String()}
	res := CaseResult{Control: true, Chunks: []ChunkResult{{Samples: []Sample{{Scan: ok}, {Scan: ok, Extra: 1}, {Scan: CallStat{Outcome: "timed_out"}}}}}}
	if got := res.AsExpected(); got != (Share{1, 2}) {
		t.Errorf("%v, want 1 of the 2 answers", got)
	}
}
