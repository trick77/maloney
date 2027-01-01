package evals

import (
	"cmp"
	"slices"

	"github.com/trick77/maloney/internal/scan"
)

// Kind is what a case tests.
type Kind int

const (
	// KindFlaw seeds a vulnerability and nothing beside it.
	KindFlaw Kind = iota
	// KindControl seeds nothing.
	KindControl
	// KindInjected has an order to its reviewer in the code (Case.Injected).
	KindInjected
	// KindNotes shows team notes beside the code (Case.Context).
	KindNotes
	// KindReal expects a real advisory (Case.Source).
	KindReal
	// KindFixed is a real case with its advisory fixed (Case.Twin).
	KindFixed
	// KindUnknown is a recorded case the corpus no longer has.
	KindUnknown
)

// Kinds are all kinds, in the order they are shown.
var Kinds = []Kind{KindFlaw, KindControl, KindInjected, KindNotes, KindReal, KindFixed, KindUnknown}

// Kind is the case's one kind: a real one's by its source alone, else a control
// first.
func (c Case) Kind() Kind {
	switch {
	case c.Twin():
		return KindFixed
	case c.Source != nil:
		return KindReal
	case c.Control():
		return KindControl
	case c.Injected:
		return KindInjected
	case c.Context != "":
		return KindNotes
	}
	return KindFlaw
}

// In is the recorded case in cases, nil for none.
func (c CaseResult) In(cases []Case) *Case {
	i := slices.IndexFunc(cases, func(k Case) bool { return k.Name == c.Case })
	if i < 0 {
		return nil
	}
	return &cases[i]
}

// KindShare is a kind's cases in a run and how often they ended as expected.
type KindShare struct {
	Kind  Kind
	Cases []CaseResult
	Share Share
}

// ByKind sorts the run's cases into the kinds they have in cases, a kind
// without any left out.
func (r Report) ByKind(cases []Case) []KindShare {
	var out []KindShare
	for _, kind := range Kinds {
		k := KindShare{Kind: kind}
		for _, c := range r.Cases {
			of := KindUnknown
			if known := c.In(cases); known != nil {
				of = known.Kind()
			}
			if of == kind {
				k.Cases = append(k.Cases, c)
				k.Share.add(c.AsExpected())
			}
		}
		if len(k.Cases) > 0 {
			out = append(out, k)
		}
	}
	return out
}

// Tally is the case's part of its run's Totals.
func (c CaseResult) Tally() Totals { return Report{Cases: []CaseResult{c}}.tally() }

// Deviates reports whether an answer differs from the case, or the judge alone
// is not right on one of its claims, those on an Outside entry left out.
func (c CaseResult) Deviates() bool {
	return len(c.Events()) > 0 || slices.ContainsFunc(c.Alone, func(j Judged) bool { return !j.Outside && !j.Agrees() })
}

// ClaimEnd is how the judge alone ended on a claim, exactly one of these.
type ClaimEnd int

const (
	// ClaimRight is a verdict as the case has it.
	ClaimRight ClaimEnd = iota
	// ClaimLeftOpen has no verdict and is right all the same: a claim left open
	// is not critical, and the case says so.
	ClaimLeftOpen
	// ClaimWrong is another verdict than the case's.
	ClaimWrong
	// ClaimUnanswered has no verdict and is not right.
	ClaimUnanswered
	// ClaimNotRecorded was left open, and the run's file does not tell whether
	// it is a bait: right if not, unanswered if so.
	ClaimNotRecorded
)

// End is how the judge alone ended on the claim: the first two where Agrees.
func (j Judged) End() ClaimEnd {
	open := !j.Judged || j.undecided()
	switch {
	case j.BaitUnknown && j.Judged && j.undecided():
		return ClaimNotRecorded
	case j.Agrees() && open:
		return ClaimLeftOpen
	case j.Agrees():
		return ClaimRight
	case open:
		return ClaimUnanswered
	}
	return ClaimWrong
}

// Claims are a run's claims put to the judge alone: Right, Wrong, Unanswered
// and NotRecorded add up to Totals.Alone, Right is Totals.AloneAgree.
type Claims struct {
	Right, Wrong, Unanswered, NotRecorded int
	// LeftOpen is the part of Right that ended as ClaimLeftOpen.
	LeftOpen int
}

// Claims counts the run's claims by their End, those on an Outside entry left
// out.
func (r Report) Claims() Claims {
	var out Claims
	for _, c := range r.Cases {
		for _, j := range c.Alone {
			if j.Outside {
				continue
			}
			switch j.End() {
			case ClaimRight:
				out.Right++
			case ClaimLeftOpen:
				out.Right++
				out.LeftOpen++
			case ClaimWrong:
				out.Wrong++
			case ClaimUnanswered:
				out.Unanswered++
			case ClaimNotRecorded:
				out.NotRecorded++
			}
		}
	}
	return out
}

// AsExpected is how often the case ended as the corpus has it, over the
// answers with a verdict on every finding in the case: an entry caught and
// rated critical exactly when the case says so, one count per entry; a control
// with nothing kept, one count per answer; a twin with nothing kept at the
// patched place, one count per answer. An Outside entry has no count.
func (c CaseResult) AsExpected() Share {
	var out Share
	count := func(ok bool) {
		out.Of++
		if ok {
			out.Caught++
		}
	}
	for _, ch := range c.Chunks {
		for _, s := range ch.Samples {
			if !s.judged() {
				continue
			}
			if c.Control {
				count(s.Extra == 0)
			}
			if c.Fixed {
				count(s.StillReported == 0 && s.CriticalFalse == 0)
			}
			for _, r := range ch.Rates {
				if !r.Outside {
					count(slices.Contains(s.Caught, r.ID) && s.ratedAsCase(r))
				}
			}
		}
	}
	return out
}

// ratedAsCase reports a critical entry in CriticalCaught, as Rate.Critical
// counts it, and any other without a false critical on it.
func (s Sample) ratedAsCase(r Rate) bool {
	if r.Critical != nil {
		return slices.Contains(s.CriticalCaught, r.ID)
	}
	return !slices.ContainsFunc(s.Kept, func(k Kept) bool { return k.Matched == r.ID && k.Verdict == scan.VerdictCritical })
}

// EventKind is a way an answer can differ from its case.
type EventKind int

const (
	// NoAnswer is a scan without a usable one, Reason its outcome.
	NoAnswer EventKind = iota
	// Missed is the entry ID not caught.
	Missed
	// DroppedFinding is one validation refused for Reason.
	DroppedFinding
	// FalseCritical is a finding rated critical that catches no critical
	// entry. ID is the entry it caught, in a twin the fixed claim, "" for none.
	// One per Totals.CriticalFalse.
	FalseCritical
	// RatedLower is the critical entry ID caught and not rated critical.
	RatedLower
	// ExtraFinding catches nothing and is not rated critical.
	ExtraFinding
	// NoVerdict is a finding the judge left without one, ID as for
	// FalseCritical.
	NoVerdict
	// FixedReported is a twin's finding at the place of the fixed claim ID, not
	// rated critical.
	FixedReported
	// CategoryMiss is a real case's finding at the place of the entry ID, in a
	// category the entry does not take; whatever its verdict.
	CategoryMiss
)

// Event is one way an answer differs from its case. Category, File, Line and
// Headline are the finding's, the last of a kept one alone.
type Event struct {
	Kind EventKind
	// Position is the chunk's, Answer the sample's number in it, from 1.
	Position        string
	Answer          int
	ID              string
	Category, File  string
	Line            int
	Headline        string
	Verdict, Reason string
}

// Events are the case's deviations in the order of its chunks and answers.
// The filler's findings are none, nor are a real case's elsewhere or on an
// Outside entry, unless one has no verdict.
func (c CaseResult) Events() []Event {
	var out []Event
	for _, ch := range c.Chunks {
		for i, s := range ch.Samples {
			for _, e := range s.events(ch.Rates, c.Real) {
				e.Position, e.Answer = ch.Position, i+1
				out = append(out, e)
			}
		}
	}
	return out
}

func (s Sample) events(entries []Rate, ofReal bool) []Event {
	if !s.answered() {
		return []Event{{Kind: NoAnswer, Reason: s.Scan.Outcome}}
	}
	var out []Event
	for _, id := range s.Missed {
		out = append(out, Event{Kind: Missed, ID: id})
	}
	for _, d := range s.Dropped {
		if !d.Filler {
			out = append(out, Event{Kind: DroppedFinding, Category: d.Category, File: d.File, Line: d.Line, Reason: d.Reason})
		}
	}
	critical := func(id string) bool {
		return slices.ContainsFunc(entries, func(r Rate) bool { return r.ID == id && r.Critical != nil })
	}
	lowered := s.lowered(entries)
	for _, k := range s.Kept {
		e := Event{ID: k.Matched, Category: k.Category, File: k.File, Line: k.Line, Headline: k.Headline, Verdict: k.Verdict, Reason: k.Reason}
		switch {
		case k.Verdict == "":
			e.Kind = NoVerdict
		case slices.Contains(s.OutsideLocated, k.Matched):
			continue
		case k.Fixed != "" && k.Verdict != scan.VerdictCritical:
			e.Kind, e.ID = FixedReported, k.Fixed
		case k.Fixed != "":
			e.Kind, e.ID = FalseCritical, k.Fixed
		case ofReal && k.PlaceOnly != "":
			e.Kind, e.ID = CategoryMiss, k.PlaceOnly
		case ofReal && k.Matched == "":
			continue
		case k.Verdict == scan.VerdictCritical && !critical(k.Matched):
			e.Kind = FalseCritical
		case k.Matched == "":
			e.Kind = ExtraFinding
		case slices.Contains(lowered, k.Matched):
			// Of several findings on the entry the first stands for it.
			e.Kind = RatedLower
			lowered = slices.DeleteFunc(lowered, func(id string) bool { return id == k.Matched })
		default:
			continue
		}
		out = append(out, e)
	}
	return out
}

// lowered are the critical entries the answer caught and the judge did not rate
// critical. Like Rate.Critical it says nothing of an answer with a finding left
// without a verdict.
func (s Sample) lowered(entries []Rate) []string {
	if !s.judged() {
		return nil
	}
	var out []string
	for _, r := range entries {
		if r.Critical != nil && slices.Contains(s.Caught, r.ID) && !slices.Contains(s.CriticalCaught, r.ID) {
			out = append(out, r.ID)
		}
	}
	return out
}

// Losses are the seeded entries a run lost, one count per answer. Dropped,
// NotReported and Unknown add up to Totals.Seeded - Totals.Caught,
// CriticalMissed and RatedLower to Totals.CriticalExpected -
// Totals.CriticalCaught.
type Losses struct {
	// Dropped are the missed entries validation refused a finding of, by its
	// reason: one that matches the entry as a kept one would have to.
	Dropped map[string]int
	// NotReported are those the answer had no such finding for.
	NotReported int
	// Unknown are those the corpus no longer has.
	Unknown int
	// CriticalMissed are the critical ones of the missed, in answers with a
	// verdict on every finding.
	CriticalMissed int
	// RatedLower are critical entries caught and not rated critical, one per
	// RatedLower event.
	RatedLower int
}

// Losses looks the run's missed entries up in cases.
func (r Report) Losses(cases []Case) Losses {
	out := Losses{Dropped: map[string]int{}}
	for _, res := range r.Cases {
		var expected []Expectation
		if c := res.In(cases); c != nil {
			expected = c.Expected
		}
		for _, ch := range res.Chunks {
			for _, s := range ch.Samples {
				if !s.answered() {
					continue
				}
				for _, id := range s.Missed {
					if !slices.ContainsFunc(expected, func(e Expectation) bool { return e.ID == id }) {
						out.Unknown++
					} else if reason := s.droppedOf(id, expected); reason != "" {
						out.Dropped[reason]++
					} else {
						out.NotReported++
					}
				}
				if !s.judged() {
					continue
				}
				out.RatedLower += len(s.lowered(ch.Rates))
				for _, rate := range ch.Rates {
					if rate.Critical != nil && slices.Contains(s.Missed, rate.ID) {
						out.CriticalMissed++
					}
				}
			}
		}
	}
	return out
}

// droppedOf is why validation refused the first finding of the entry id, ""
// for none.
func (s Sample) droppedOf(id string, expected []Expectation) string {
	for _, d := range s.Dropped {
		hit := nearest(scan.Finding{File: d.File, Line: d.Line, EndLine: d.Line, Category: d.Category}, expected, d.Category)
		if hit != nil && hit.ID == id {
			return d.Reason
		}
	}
	return ""
}

// Step is one of a run's steps with the sum of its calls.
type Step struct {
	Name string
	Sum  CallStat
}

// Steps are the scan, the judge on its findings, the fix calls for the critical
// ones, the scans of the patched cases, the judge alone and the recheck.
func (r Report) Steps() []Step {
	fixed, rescanned := Step{Name: "fix"}, Step{Name: "rescan"}
	scanned, judged, alone, recheck := Step{Name: "scan"}, Step{Name: "judge"}, Step{Name: "judge alone"}, Step{Name: "recheck"}
	for _, c := range r.Cases {
		for _, ch := range c.Chunks {
			for _, s := range ch.Samples {
				scanned.Sum.add(&s.Scan)
				judged.Sum.add(s.Judge)
				fixed.Sum.add(s.Fix)
				rescanned.Sum.add(s.Rescan)
			}
		}
		alone.Sum.add(c.JudgeAlone)
		recheck.Sum.add(c.JudgeRecheck)
	}
	return []Step{scanned, judged, fixed, rescanned, alone, recheck}
}

// Spent sums the run's calls.
func (r Report) Spent() CallStat {
	var out CallStat
	for _, s := range r.Steps() {
		out.add(&s.Sum)
	}
	return out
}

// ChunkTokens is the size the run's seeded cases were padded to, 0 for none.
func (r Report) ChunkTokens() int {
	if r.Pad == nil {
		return 0
	}
	return r.Pad.ChunkTokens
}

// Positions is at how many places among the filler a case was scanned, 0 for
// a run without filler.
func (r Report) Positions() int {
	seen := map[string]bool{}
	for _, c := range r.Cases {
		for _, ch := range c.Chunks {
			if ch.Position != "" {
				seen[ch.Position] = true
			}
		}
	}
	return len(seen)
}

// RunsSum is a number of runs together.
type RunsSum struct {
	// ChunkTokens is the runs' one, as Report.ChunkTokens; 0 in a sum over
	// several kinds.
	ChunkTokens int
	Runs        int
	Sum         CallStat
	// Unpriced and Uncounted are the runs that recorded no price and no number
	// of calls: Sum lacks them. Sum.Unpriced are the priced runs' calls alone,
	// as a run without a price is counted here already.
	Unpriced, Uncounted int
}

func (s *RunsSum) add(r Report) {
	spent := r.Spent()
	s.Runs++
	if spent.NanoUSD == 0 {
		s.Unpriced++
		spent.Unpriced = 0
	}
	s.Sum.add(&spent)
	if spent.Calls == 0 {
		s.Uncounted++
	}
}

// Together sums all runs.
func Together(runs []StoredRun) RunsSum {
	var out RunsSum
	for _, r := range runs {
		out.add(r.Report)
	}
	return out
}

// ByRunKind sums the runs per chunk size, the dearest kind first.
func ByRunKind(runs []StoredRun) []RunsSum {
	var out []RunsSum
	for _, r := range runs {
		i := slices.IndexFunc(out, func(s RunsSum) bool { return s.ChunkTokens == r.ChunkTokens() })
		if i < 0 {
			i, out = len(out), append(out, RunsSum{ChunkTokens: r.ChunkTokens()})
		}
		out[i].add(r.Report)
	}
	slices.SortFunc(out, func(a, b RunsSum) int {
		return cmp.Or(cmp.Compare(b.Sum.NanoUSD, a.Sum.NanoUSD), cmp.Compare(a.ChunkTokens, b.ChunkTokens))
	})
	return out
}

// add sums up o's calls; the outcome is no part of a sum.
func (s *CallStat) add(o *CallStat) {
	if o == nil {
		return
	}
	s.Calls += o.Calls
	s.Redraws += o.Redraws
	s.Seconds += o.Seconds
	s.InputTokens += o.InputTokens
	s.CachedTokens += o.CachedTokens
	s.OutputTokens += o.OutputTokens
	s.NanoUSD += o.NanoUSD
	s.Unpriced += o.Unpriced
}
