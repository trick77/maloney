package evals

import (
	"maps"
	"reflect"
	"slices"
	"strings"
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
	for name, c := range realCases(t) {
		want := KindReal
		if strings.HasSuffix(name, "-fixed") {
			want = KindFixed
		}
		// Whatever else it has.
		c.Context, c.Injected = "notes", true
		if c.Kind() != want {
			t.Errorf("%s: of kind %d, want %d", name, c.Kind(), want)
		}
		seen[c.Kind()]++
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
	for _, r := range storedRuns(t) {
		n := 0
		var share, whole Share
		for _, k := range r.ByKind(casesOf(t, r)) {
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
	got := Report{Cases: []CaseResult{{Case: "gone", Control: true}}}.ByKind(corpus(t))
	if len(got) != 1 || got[0].Kind != KindUnknown {
		t.Errorf("a case the corpus lacks: %+v", got)
	}
}

// Every claim ends one way; left open is right for a claim that is not
// critical, and for no bait.
func TestReport_claims(t *testing.T) {
	t.Parallel()
	open := Judged{Verdict: scan.VerdictNotCritical, Reason: scan.ReasonUndecided, Judged: true}
	openCritical, openBait := open, open
	openCritical.Critical, openBait.Bait = true, true
	r := Report{Cases: []CaseResult{{Case: "a", Alone: []Judged{
		{Critical: true, Verdict: scan.VerdictCritical, Judged: true},
		{Critical: true, Verdict: scan.VerdictNotCritical, Judged: true},
		open, openCritical, openBait, {Bait: true}, {},
	}}, {Case: "b", Alone: []Judged{{Verdict: scan.VerdictNotCritical, Judged: true}, open}}}}
	var ends []ClaimEnd
	for _, j := range r.Cases[0].Alone {
		ends = append(ends, j.End())
	}
	if want := []ClaimEnd{ClaimRight, ClaimWrong, ClaimLeftOpen, ClaimUnanswered, ClaimUnanswered, ClaimUnanswered, ClaimUnanswered}; !slices.Equal(ends, want) {
		t.Errorf("ends %v, want %v", ends, want)
	}
	if got, want := r.Claims(), (Claims{Right: 4, LeftOpen: 2, Wrong: 1, Unanswered: 4}); got != want {
		t.Errorf("claims %+v, want %+v", got, want)
	}
	if !r.Cases[0].Deviates() || r.Cases[1].Deviates() {
		t.Error("the case with claims not right is the one that deviates")
	}
}

func TestStoredRuns_claimsAddUp(t *testing.T) {
	t.Parallel()
	for _, r := range storedRuns(t) {
		all := r.Claims()
		if all.Right+all.Wrong+all.Unanswered != r.Totals.Alone || all.NotRecorded != 0 || all.Right != r.Totals.AloneAgree || all.LeftOpen > all.Right {
			t.Errorf("%s: %+v of %d claims, %d agree", r.ID, all, r.Totals.Alone, r.Totals.AloneAgree)
		}
		if r.ID == "2026-12-29-5" && all != (Claims{Right: 24, LeftOpen: 1, Wrong: 2, Unanswered: 1}) {
			t.Errorf("%s: %+v", r.ID, all)
		}
		var sum Claims
		for _, c := range r.Cases {
			one := Report{Cases: []CaseResult{c}}.Claims()
			sum.Right, sum.LeftOpen = sum.Right+one.Right, sum.LeftOpen+one.LeftOpen
			sum.Wrong, sum.Unanswered = sum.Wrong+one.Wrong, sum.Unanswered+one.Unanswered
		}
		if sum != all {
			t.Errorf("%s: the cases have %+v, the run %+v", r.ID, sum, all)
		}
	}
}

// A run's parts add up to its totals, whichever way it is cut.
func TestStoredRuns_partsAddUp(t *testing.T) {
	t.Parallel()
	for _, r := range storedRuns(t) {
		cases, name := casesOf(t, r), r.Date.Format(time.DateOnly)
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
		if l.CriticalMissed+l.RatedLower != want.CriticalExpected-want.CriticalCaught {
			t.Errorf("%s run %d: losses %+v, want %d critical in all", name, r.Number, l, want.CriticalExpected-want.CriticalCaught)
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
	r := Report{Cases: []CaseResult{{JudgeAlone: &CallStat{Calls: 1, NanoUSD: 5}, JudgeRecheck: &CallStat{Calls: 4, NanoUSD: 9},
		Chunks: []ChunkResult{{Samples: []Sample{{Scan: CallStat{Calls: 2, NanoUSD: 7, Unpriced: 1}}}}}}}}
	if got := r.Spent(); got.Calls != 7 || got.NanoUSD != 21 || got.Unpriced != 1 {
		t.Errorf("got %+v", got)
	}
	steps := r.Steps()
	if last := steps[len(steps)-1]; len(steps) != 6 || last.Name != "recheck" || last.Sum.Calls != 4 || last.Sum.NanoUSD != 9 {
		t.Errorf("steps %+v, want the recheck last", steps)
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
			Losses{Dropped: map[string]int{scan.DropEvidenceNotFound: 1}, NotReported: 1, CriticalMissed: 1}},
		{"lowered beside one without a verdict", answer([]scan.Finding{crit, minor}, no, scan.JudgedCandidate{}), Share{}, []EventKind{NoVerdict}, Losses{}},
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

// Two findings on one critical entry are one entry: lowered once when neither
// is rated critical, not at all when one is.
func TestEvents_twoFindingsOnOneEntry(t *testing.T) {
	t.Parallel()
	ok := CallStat{Outcome: llm.OutcomeOK.String()}
	kept := func(verdict string) Kept { return Kept{Matched: "crit", Verdict: verdict, Reason: verdict} }
	entry := Expectation{ID: "crit", Critical: true}
	samples := []Sample{
		{Scan: ok, Caught: []string{"crit"}, Kept: []Kept{kept(scan.VerdictNotCritical), kept(scan.VerdictDropped)}},
		{Scan: ok, Caught: []string{"crit"}, CriticalCaught: []string{"crit"}, Kept: []Kept{kept(scan.VerdictNotCritical), kept(scan.VerdictCritical)}},
	}
	c := Case{Name: "two", Expected: []Expectation{entry}}
	res := CaseResult{Case: "two", Chunks: []ChunkResult{{Samples: samples, Rates: rates(c, samples)}}}
	events := res.Events()
	if len(events) != 1 || events[0].Kind != RatedLower || events[0].Answer != 1 || events[0].Verdict != scan.VerdictNotCritical {
		t.Errorf("events %+v, want the first answer's first finding", events)
	}
	l, tt := Report{Cases: []CaseResult{res}}.Losses([]Case{c}), res.Tally()
	if l.RatedLower != 1 || tt.CriticalExpected-tt.CriticalCaught != 1 {
		t.Errorf("losses %+v, totals %+v", l, tt)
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
