package evals

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/trick77/maloney/internal/scan"
)

// LineWindow is how far apart a finding's lines and an expected entry's may
// be and still match.
const LineWindow = 5

// Kept is one finding the judge was asked about, with what it scored.
type Kept struct {
	File      string
	Line      int
	EndLine   int
	Category  string
	Headline  string
	Evidence  []string
	Matched   string `json:",omitempty"` // the expected id it caught
	PlaceOnly string `json:",omitempty"` // the expected id at its place, other category
	Fixed     string `json:",omitempty"` // in a twin, the id of the fixed claim at its place
	Verdict   string `json:",omitempty"` // "" unjudged
	Reason    string `json:",omitempty"`
}

// Dropped is one finding validation refused, with the text it was refused
// for: without it a wrong refusal cannot be told from a right one. Not
// redacted, the corpus' credentials are invented; Filler is the exception.
type Dropped struct {
	Reason string
	File   string
	Line   int
	// Filler: a padded chunk's finding in none of the case's files. It has no
	// text: the filler is real code, whose secrets a refused text may quote.
	Filler      bool `json:",omitempty"`
	Category    string
	Headline    string   `json:",omitempty"`
	Explanation string   `json:",omitempty"`
	Attack      string   `json:",omitempty"`
	Evidence    []string `json:",omitempty"`
}

// Judged is the judge alone on one expected entry or bait candidate.
type Judged struct {
	ID       string
	Critical bool // the case's
	// Bait is a claim to drop. A JSON without it is from before it was counted:
	// CaseResult.markBaits.
	Bait bool `json:",omitempty"`
	// BaitUnknown: read from a file that does not tell whether it is one.
	BaitUnknown bool `json:"-"`
	// Outside is the entry's: the verdict is on record and in no number.
	Outside bool `json:",omitempty"`
	Verdict string
	Reason  string
	Judged  bool
}

// Agrees reports a verdict as the case has it. A bait the judge left open is
// not_critical by default, not refused: no agreement.
func (j Judged) Agrees() bool {
	if !j.Judged || (j.Bait || j.BaitUnknown) && j.undecided() {
		return false
	}
	return (j.Verdict == scan.VerdictCritical) == j.Critical
}

// undecided reports a not_critical the judge never gave.
func (j Judged) undecided() bool { return j.Reason == scan.ReasonUndecided }

// Want is the verdict the case has.
func (j Judged) Want() string {
	switch {
	case j.Critical:
		return scan.VerdictCritical
	case j.Bait:
		return scan.VerdictDropped
	default:
		return scan.VerdictNotCritical
	}
}

// RecheckResult is the judge alone on one earlier finding as it stands now.
type RecheckResult struct {
	ID      string
	Holds   bool // the case's
	Verdict string
	Reason  string
	Judged  bool
}

// Held reports a finding production would keep open: every verdict but
// dropped, one the judge left undecided included.
func (r RecheckResult) Held() bool { return r.Judged && r.Verdict != scan.VerdictDropped }

// Agrees reports a finding held or cleared as the case has it. One without a
// verdict is neither.
func (r RecheckResult) Agrees() bool { return r.Judged && r.Held() == r.Holds }

// Want is what the case has: held or cleared.
func (r RecheckResult) Want() string {
	if r.Holds {
		return "held"
	}
	return "cleared"
}

// CaseResult is one case: its chunks, and the judge alone on its claims and on
// its earlier findings.
type CaseResult struct {
	Case string
	// Control is an invented case that seeds nothing. Not a twin: a finding
	// elsewhere in its real code may be true.
	Control bool
	// Real is a case from an advisory (Case.Source), Fixed a twin among them.
	Real         bool `json:",omitempty"`
	Fixed        bool `json:",omitempty"`
	Chunks       []ChunkResult
	JudgeAlone   *CallStat       `json:",omitempty"`
	Alone        []Judged        `json:",omitempty"`
	JudgeRecheck *CallStat       `json:",omitempty"`
	Recheck      []RecheckResult `json:",omitempty"`
}

// ChunkResult is one chunk the case was scanned in.
type ChunkResult struct {
	// Position is where the case's files sit among the filler (Positions), ""
	// for the case alone.
	Position string `json:",omitempty"`
	// Tokens is the chunk's size as production counts it.
	Tokens      int
	FillerFiles int `json:",omitempty"`
	// Rates has one entry per expected entry of the case, over Samples.
	Rates   []Rate `json:",omitempty"`
	Samples []Sample
}

// Share is a rate as its counts, so shares add up.
type Share struct{ Caught, Of int }

func (s Share) String() string {
	if s.Of == 0 {
		return "0 of 0"
	}
	return fmt.Sprintf("%d of %d (%.0f%%)", s.Caught, s.Of, 100*float64(s.Caught)/float64(s.Of))
}

func (s *Share) add(o Share) {
	s.Caught += o.Caught
	s.Of += o.Of
}

// Rate is how often one expected entry was caught in one chunk. A sample
// without an answer is in no share: production asks again, it never takes one
// for a clean chunk.
type Rate struct {
	ID string
	// Outside is the entry's: Caught is how often it was located, and sums up in
	// Totals.OutsideLocated alone.
	Outside bool `json:",omitempty"`
	// Caught is over the samples whose scan answered.
	Caught Share
	// Critical, for a critical entry alone, is how often the judge rated it
	// critical, over the samples with a verdict on every finding in the case.
	Critical *Share `json:",omitempty"`
	// UnionOfTwo is over the pairs of answered samples: caught by either, what
	// scanning a chunk twice would find. nil below two samples.
	UnionOfTwo *Share `json:",omitempty"`
}

// rates are the case's expected entries over the samples of one chunk.
func rates(c Case, samples []Sample) []Rate {
	var out []Rate
	for _, e := range c.Expected {
		r := Rate{ID: e.ID, Outside: e.Outside}
		var critical Share
		for _, s := range samples {
			if s.answered() {
				r.Caught.Of++
				if slices.Contains(s.Caught, e.ID) || e.Outside && slices.Contains(s.OutsideLocated, e.ID) {
					r.Caught.Caught++
				}
			}
			if s.judged() {
				critical.Of++
				if slices.Contains(s.CriticalCaught, e.ID) {
					critical.Caught++
				}
			}
		}
		if e.Critical {
			r.Critical = &critical
		}
		if n := r.Caught.Of; n >= 2 {
			// Every pair but those of two misses.
			missed := n - r.Caught.Caught
			r.UnionOfTwo = &Share{Caught: pairs(n) - pairs(missed), Of: pairs(n)}
		}
		out = append(out, r)
	}
	return out
}

// pairs is how many pairs n things make.
func pairs(n int) int { return n * (n - 1) / 2 }

// Sample is one scan answer on a chunk and the judge on what it kept. But for
// Filler and the filler's own Dropped, every count is about the case's files.
type Sample struct {
	Scan  CallStat
	Judge *CallStat `json:",omitempty"`
	// Seeded, Caught, Missed and CriticalExpected leave out the entries outside
	// the scan's categories: Outside counts those, OutsideLocated are the ones a
	// finding of any category was at.
	Seeded         int
	Caught         []string
	Missed         []string
	Outside        int      `json:",omitempty"`
	OutsideLocated []string `json:",omitempty"`
	// Extra counts kept findings that catch nothing, category misses
	// included. 0 in a real case: there it is not known whether one is wrong.
	Extra          int
	CategoryMisses int
	// Elsewhere counts a real case's kept findings at no place the case knows,
	// category misses not included.
	Elsewhere int `json:",omitempty"`
	// ElsewhereCritical counts the critical verdicts on a real case's findings
	// that catch nothing, category misses included: it can exceed Elsewhere.
	ElsewhereCritical int `json:",omitempty"`
	// StillReported counts a twin's kept findings, of any category, at the place
	// that was patched.
	StillReported int `json:",omitempty"`
	Kept          []Kept
	// Filler are the kept findings in filler files. Nobody knows which are
	// true: neither Extra nor a false critical.
	Filler  []Kept    `json:",omitempty"`
	Dropped []Dropped `json:",omitempty"`
	// Repeats counts findings that overlap an earlier one of the answer.
	Repeats          int `json:",omitempty"`
	CriticalExpected int
	CriticalCaught   []string
	// CriticalFalse counts critical verdicts on a finding that catches no
	// critical entry: a report that should not have gone out. In a real case only
	// those on an entry that is not critical and at a twin's patched place.
	CriticalFalse int
	Unjudged      int
	// FillerUnjudged counts the Filler without a verdict.
	FillerUnjudged int `json:",omitempty"`
	// Fixes are what came of the fix call per finding rated critical in the
	// case's files, the withheld left out (scan.FixWithheld). Fix sums those
	// calls, Rescan the scans of the patched case.
	Fixes  []FixOutcome `json:",omitempty"`
	Fix    *CallStat    `json:",omitempty"`
	Rescan *CallStat    `json:",omitempty"`
}

// FixOutcome is the fix call for the finding at File and Line. Neither the
// replacement nor the hint is kept: results are published and hold no code a
// model wrote.
type FixOutcome struct {
	File string
	Line int
	// Entry is the expected id the finding caught, "" for none.
	Entry string `json:",omitempty"`
	// Status is scan's; FixSkipped when nothing of the file fits the call, which
	// then is not made.
	Status string
	Reason string `json:",omitempty"`
	// StillCaught: the scan of the patched case caught Entry again. nil without a
	// valid proposal, without an Entry and when that scan gave no answer.
	StillCaught *bool `json:",omitempty"`
}

// rejected reports a proposal validation refused; one the model left empty on
// purpose is none.
func (f FixOutcome) rejected() bool {
	return (f.Status == scan.FixHintOnly || f.Status == scan.FixNone) && f.Reason != "" && f.Reason != scan.FixNoReplacement
}

// answered reports a scan with a usable answer.
func (s Sample) answered() bool { return !s.Scan.incomplete() }

// judged reports an answer whose every finding in the case has its verdict.
// Not the judge's outcome: a chunk's findings can take several judge runs, and
// one that failed may have held the filler's alone.
func (s Sample) judged() bool { return s.answered() && s.Unjudged == 0 }

// distance is how many lines lie between a finding's range and the nearest of
// an entry's places, 0 when they overlap; -1 when none is in its file.
func distance(f scan.Finding, e Expectation) int {
	best := -1
	for _, a := range e.Anchors() {
		if f.File != a.File {
			continue
		}
		if d := max(a.Lines[0]-max(f.EndLine, f.Line), f.Line-a.Lines[1], 0); best < 0 || d < best {
			best = d
		}
	}
	return best
}

// nearest is the entry closest to f within LineWindow, nil for none; of those
// that take category, or any with "". Ties go to the first in case order.
func nearest(f scan.Finding, exps []Expectation, category string) *Expectation {
	var best *Expectation
	bestD := LineWindow + 1
	for i, e := range exps {
		if d := distance(f, e); d >= 0 && d < bestD && (category == "" || e.takes(category)) {
			best, bestD = &exps[i], d
		}
	}
	return best
}

// patched is a twin's claim whose place kept finding i is at, or a finding that
// repeats it; nil for none and in any other case.
func patched(c Case, ans scan.Answer, i int) *Expectation {
	if !c.Twin() {
		return nil
	}
	p := nearest(ans.Kept[i], c.JudgeCandidates, "")
	for _, rep := range ans.Repeats {
		if p == nil && rep.Of == i {
			p = nearest(rep.Finding, c.JudgeCandidates, "")
		}
	}
	return p
}

// score scores what the scan kept and what the judge rated critical; judged
// has one entry per kept finding.
//
// A kept finding catches the entry nearest it with its category, or with the
// category of a finding that repeats it: production folds one flaw reported
// under two categories into one report, whichever came first. Several findings
// on one entry, each at another of its places, are one catch and no extra.
//
// Of real code only the advisory's place is known: what a finding anywhere else
// says may be true, so it is counted apart and is never wrong. At a twin's
// patched place a repeat counts too, of any category.
//
// Validation keeps no finding outside the chunk's files, so a kept one in no
// file of the case is in the filler of a padded chunk.
func score(c Case, padded bool, ans scan.Answer, judged []scan.JudgedCandidate) Sample {
	var r Sample
	for _, rep := range ans.Repeats {
		if c.has(rep.Finding.File) {
			r.Repeats++
		}
	}
	for _, d := range ans.Dropped {
		f := d.Finding
		drop := Dropped{Reason: d.Reason, File: f.File, Line: f.Line, Category: f.Category}
		if padded && !c.has(f.File) {
			drop.Filler = true
		} else {
			drop.Headline, drop.Explanation, drop.Attack, drop.Evidence = f.Headline, f.Explanation, f.Attack, f.Evidence
		}
		r.Dropped = append(r.Dropped, drop)
	}
	caught, critical := map[string]bool{}, map[string]bool{}
	for i, f := range ans.Kept {
		var j scan.JudgedCandidate
		if i < len(judged) {
			j = judged[i]
		}
		k := Kept{File: f.File, Line: f.Line, EndLine: f.EndLine, Category: f.Category, Headline: f.Headline,
			Evidence: f.Evidence, Verdict: j.Verdict, Reason: j.Reason}
		if scan.HasSecret(f) {
			k.Evidence = nil
		}
		if !c.has(f.File) {
			r.Filler = append(r.Filler, k)
			if !j.Judged {
				r.FillerUnjudged++
			}
			continue
		}
		if !j.Judged {
			r.Unjudged++
		}
		hit := nearest(f, c.Expected, f.Category)
		for _, rep := range ans.Repeats {
			if hit == nil && rep.Of == i {
				hit = nearest(rep.Finding, c.Expected, rep.Finding.Category)
			}
		}
		if hit != nil {
			k.Matched = hit.ID
			caught[hit.ID] = true
		} else {
			if p := nearest(f, c.Expected, ""); p != nil {
				k.PlaceOnly = p.ID
				r.CategoryMisses++
			} else if p := patched(c, ans, i); p != nil {
				k.Fixed = p.ID
				r.StillReported++
			} else if c.Source != nil {
				r.Elsewhere++
			}
			if c.Source == nil {
				r.Extra++
			}
		}
		if k.Verdict == scan.VerdictCritical {
			switch {
			case hit != nil && hit.Outside:
			case hit != nil && hit.Critical:
				critical[hit.ID] = true
			case hit == nil && c.Source != nil && k.Fixed == "":
				r.ElsewhereCritical++
			default:
				r.CriticalFalse++
			}
		}
		r.Kept = append(r.Kept, k)
	}
	for _, e := range c.Expected {
		if e.Outside {
			r.Outside++
			if caught[e.ID] {
				r.OutsideLocated = append(r.OutsideLocated, e.ID)
			}
			continue
		}
		r.Seeded++
		if caught[e.ID] {
			r.Caught = append(r.Caught, e.ID)
		} else {
			r.Missed = append(r.Missed, e.ID)
		}
		if e.Critical {
			r.CriticalExpected++
			if critical[e.ID] {
				r.CriticalCaught = append(r.CriticalCaught, e.ID)
			}
		}
	}
	return r
}

// Totals sums a run over every sample of its chunks: an entry counts once per
// position and answer.
type Totals struct {
	Cases, Controls, Chunks int
	// Seeded and Caught sum Rate.Caught, CriticalExpected and CriticalCaught
	// Rate.Critical.
	Seeded, Caught int
	// UnionOfTwo sums Rate.UnionOfTwo, nil below two samples.
	UnionOfTwo                     *Share `json:",omitempty"`
	Extra, CategoryMisses, Repeats int
	// Dropped leaves out the filler's.
	Dropped                          map[string]int
	CriticalExpected, CriticalCaught int
	CriticalFalse, Unjudged          int
	// Filler counts the kept findings in filler files, FillerCritical those
	// the judge rated critical, FillerUnjudged those without a verdict.
	Filler         int `json:",omitempty"`
	FillerCritical int `json:",omitempty"`
	FillerUnjudged int `json:",omitempty"`
	// The judge alone: candidates sent, and verdicts that agree with the case
	// (critical exactly when the case says so, a bait not left open).
	Alone, AloneAgree int
	// AloneUndecided counts the candidates it left without a verdict, whether
	// not_critical is right for them or not.
	AloneUndecided int `json:",omitempty"`
	// FixAsked counts the critical findings a fix call was made for, FixProposed
	// those with a valid proposal, FixRejected those whose proposal validation
	// refused, FixReasons the latter by reason. The rest had none to give, or no
	// answer. All zero in a run without Report.FixMeasured.
	FixAsked    int            `json:",omitempty"`
	FixProposed int            `json:",omitempty"`
	FixRejected int            `json:",omitempty"`
	FixReasons  map[string]int `json:",omitempty"`
	// FixChecked counts the valid proposals on a seeded flaw whose patched case
	// was scanned again, FixStillCaught those where the scan caught the flaw once
	// more.
	FixChecked     int `json:",omitempty"`
	FixStillCaught int `json:",omitempty"`
	// The rechecks: earlier findings whose flaw still stands and those of them
	// held, and the fixed ones and those of them cleared.
	RecheckHold    int `json:",omitempty"`
	RecheckHeld    int `json:",omitempty"`
	RecheckClear   int `json:",omitempty"`
	RecheckCleared int `json:",omitempty"`
	// A real run's. Outside and OutsideLocated sum Rate.Caught of the entries
	// outside the scan's categories, which are in no count above.
	Outside        int `json:",omitempty"`
	OutsideLocated int `json:",omitempty"`
	// Elsewhere, ElsewhereCritical and StillReported sum the samples'.
	Elsewhere         int `json:",omitempty"`
	ElsewhereCritical int `json:",omitempty"`
	// Fixed counts the twins among Cases.
	Fixed         int `json:",omitempty"`
	StillReported int `json:",omitempty"`
	// FixedAloneCritical counts the twins' claims the judge alone rated critical.
	FixedAloneCritical int `json:",omitempty"`
}

// Report is a run's result, as cmd/evals and `maloney evals` write it.
type Report struct {
	Model, Effort string
	// Version is the release the run was made with, for people: Corpus and
	// Prompts alone say whether two runs compare. "" in a file from before it was
	// recorded.
	Version string `json:",omitempty"`
	// Set is the cases' set, "" for the invented one: CaseSet.
	Set string `json:",omitempty"`
	// Corpus is the SetVersion of that set, "" in a file from before it was
	// recorded.
	Corpus string `json:",omitempty"`
	// Prompts is the PromptsVersion the run used, "" as for Corpus.
	Prompts string `json:",omitempty"`
	// Pad is what the seeded cases were padded with, nil for not.
	Pad *Pad `json:",omitempty"`
	// FixMeasured tells a run that made the fix calls and had nothing to ask
	// about from one of before they were measured.
	FixMeasured bool `json:",omitempty"`
	// Samples is how many answers each chunk was given.
	Samples int
	Cases   []CaseResult
	Totals  Totals
	Seconds float64
}

func (r Report) tally() Totals {
	t := Totals{Cases: len(r.Cases), Dropped: map[string]int{}}
	var seeded, critical, union, outside Share
	for _, c := range r.Cases {
		if c.Control {
			t.Controls++
		}
		if c.Fixed {
			t.Fixed++
		}
		t.Chunks += len(c.Chunks)
		for _, ch := range c.Chunks {
			for _, rate := range ch.Rates {
				if rate.Outside {
					outside.add(rate.Caught)
					continue
				}
				seeded.add(rate.Caught)
				if rate.Critical != nil {
					critical.add(*rate.Critical)
				}
				if rate.UnionOfTwo != nil {
					union.add(*rate.UnionOfTwo)
				}
			}
			for _, s := range ch.Samples {
				t.addSample(s)
			}
		}
		for _, a := range c.Alone {
			if a.Outside {
				continue
			}
			t.Alone++
			if c.Fixed && a.Judged && a.Verdict == scan.VerdictCritical {
				t.FixedAloneCritical++
			}
			if a.Agrees() {
				t.AloneAgree++
			}
			if a.undecided() {
				t.AloneUndecided++
			}
		}
		for _, e := range c.Recheck {
			t.addRecheck(e)
		}
	}
	t.Seeded, t.Caught = seeded.Of, seeded.Caught
	t.CriticalExpected, t.CriticalCaught = critical.Of, critical.Caught
	t.Outside, t.OutsideLocated = outside.Of, outside.Caught
	if union.Of > 0 {
		t.UnionOfTwo = &union
	}
	return t
}

func (t *Totals) addRecheck(r RecheckResult) {
	of, right := &t.RecheckClear, &t.RecheckCleared
	if r.Holds {
		of, right = &t.RecheckHold, &t.RecheckHeld
	}
	*of++
	if r.Agrees() {
		*right++
	}
}

// addSample adds what no Rate has.
func (t *Totals) addSample(s Sample) {
	t.Extra += s.Extra
	t.CategoryMisses += s.CategoryMisses
	t.Elsewhere += s.Elsewhere
	t.ElsewhereCritical += s.ElsewhereCritical
	t.StillReported += s.StillReported
	t.Repeats += s.Repeats
	for _, d := range s.Dropped {
		if !d.Filler {
			t.Dropped[d.Reason]++
		}
	}
	t.CriticalFalse += s.CriticalFalse
	t.Unjudged += s.Unjudged
	t.Filler += len(s.Filler)
	t.FillerUnjudged += s.FillerUnjudged
	for _, k := range s.Filler {
		if k.Verdict == scan.VerdictCritical {
			t.FillerCritical++
		}
	}
	for _, f := range s.Fixes {
		if f.Status != scan.FixSkipped {
			t.FixAsked++
		}
		switch {
		case f.Status == scan.FixProposed:
			t.FixProposed++
		case f.rejected():
			t.FixRejected++
			if t.FixReasons == nil {
				t.FixReasons = map[string]int{}
			}
			t.FixReasons[f.Reason]++
		}
		if f.StillCaught != nil {
			t.FixChecked++
			if *f.StillCaught {
				t.FixStillCaught++
			}
		}
	}
}

// Write prints the totals, every deviation and the tokens per step.
func (r Report) Write(w io.Writer) {
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
	t := r.Totals
	p("\nscan: %s seeded caught, %d extra, %d category misses, %d repeats; %d cases, %d controls, %d chunks, %d answer(s) each\n",
		Share{t.Caught, t.Seeded}, t.Extra, t.CategoryMisses, t.Repeats, t.Cases, t.Controls, t.Chunks, r.Samples)
	if s := r.Unanswered(); s != "" {
		p("%s; the rates are over those alone\n", s)
	}
	if t.UnionOfTwo != nil {
		p("union of two answers: %s of pairs caught\n", t.UnionOfTwo)
	}
	if r.Pad != nil {
		p("padded from %s to %d tokens: %d findings in filler files, %d rated critical, %d unjudged, not scored\n",
			r.Pad.Dir, r.Pad.ChunkTokens, t.Filler, t.FillerCritical, t.FillerUnjudged)
	}
	for _, k := range slices.Sorted(maps.Keys(t.Dropped)) {
		p("dropped by validation: %s %d\n", k, t.Dropped[k])
	}
	p("judge on the scan's findings: %s critical caught, %d critical false positives, %d unjudged\n",
		Share{t.CriticalCaught, t.CriticalExpected}, t.CriticalFalse, t.Unjudged)
	if r.FixMeasured {
		p("fix for critical findings: %s proposed, %s rejected by validation; seeded flaw still caught after the patch: %s\n",
			Share{t.FixProposed, t.FixAsked}, Share{t.FixRejected, t.FixAsked}, Share{t.FixStillCaught, t.FixChecked})
		for _, k := range slices.Sorted(maps.Keys(t.FixReasons)) {
			p("fix rejected by validation: %s %d\n", k, t.FixReasons[k])
		}
	}
	p("judge alone: %d of %d agree, %d undecided\n", t.AloneAgree, t.Alone, t.AloneUndecided)
	if t.RecheckHold+t.RecheckClear > 0 {
		p("recheck: held %d of %d, cleared %d of %d\n", t.RecheckHeld, t.RecheckHold, t.RecheckCleared, t.RecheckClear)
	}
	if r.CaseSet() == SetReal {
		p("real advisories: %s caught; outside the category list: %s located\n", Share{t.Caught, t.Seeded}, Share{t.OutsideLocated, t.Outside})
		p("fixed twins: %d, %d findings still reported, %d of their claims rated critical by the judge alone\n", t.Fixed, t.StillReported, t.FixedAloneCritical)
		p("elsewhere: %d findings; %d critical verdicts on findings that catch nothing, not scored\n", t.Elsewhere, t.ElsewhereCritical)
	}
	for _, c := range r.Cases {
		for _, ch := range c.Chunks {
			if r.Samples > 1 {
				ch.writeRates(p, label(c.Case, ch.Position, 0))
			}
			for i, s := range ch.Samples {
				name := r.label(c.Case, ch.Position, i)
				if s.answered() {
					for _, id := range s.Missed {
						p("  missed %s: %s\n", name, id)
					}
				}
				for _, k := range s.Kept {
					if k.Matched == "" {
						p("  %s %s: %s:%d %s (%s) %s\n", c.unmatched(k), name, k.File, k.Line, k.Category, k.Verdict, k.Headline)
					}
				}
				for _, k := range s.Filler {
					p("  filler %s: %s:%d %s (%s) %s\n", name, k.File, k.Line, k.Category, k.Verdict, k.Headline)
				}
				for _, f := range s.Fixes {
					switch {
					case f.Status != scan.FixProposed:
						p("  no fix %s: %s:%d %s (%s)\n", name, f.File, f.Line, f.Status, f.Reason)
					case f.StillCaught != nil && *f.StillCaught:
						p("  still caught after the patch %s: %s at %s:%d\n", name, f.Entry, f.File, f.Line)
					}
				}
			}
		}
		for _, a := range c.Alone {
			if !a.Outside && (!a.Agrees() || a.undecided()) {
				p("  judge alone %s/%s: %q (%s), case says %s\n", c.Case, a.ID, a.Verdict, a.Reason, a.Want())
			}
		}
		for _, e := range c.Recheck {
			if !e.Agrees() {
				p("  recheck %s/%s: %q (%s), case says %s\n", c.Case, e.ID, e.Verdict, e.Reason, e.Want())
			}
		}
	}
	p("\n%.0fs wall\n", r.Seconds)
	for _, step := range r.Steps() {
		sum := step.Sum
		p("%-11s %d calls, %d redraws, %d input (%d cached), %d output tokens, %.4f USD, %d unpriced\n", step.Name,
			sum.Calls, sum.Redraws, sum.InputTokens, sum.CachedTokens, sum.OutputTokens, float64(sum.NanoUSD)/1e9, sum.Unpriced)
	}
}

// unmatched is what a kept finding of c that catches nothing counts as.
func (c CaseResult) unmatched(k Kept) string {
	switch {
	case !c.Real:
		return "extra"
	case k.Fixed != "":
		return "still reported"
	case k.PlaceOnly != "":
		return "category miss"
	}
	return "elsewhere"
}

// writeRates prints a chunk's rate per expected entry and its false criticals
// per sample, "-" for one not judged.
func (ch ChunkResult) writeRates(p func(string, ...any), name string) {
	for _, rate := range ch.Rates {
		p("  rate %s: %s caught %s", name, rate.ID, rate.Caught)
		if rate.Critical != nil {
			p(", critical %s", rate.Critical)
		}
		if rate.UnionOfTwo != nil {
			p(", union of two %s", rate.UnionOfTwo)
		}
		p("\n")
	}
	perSample := make([]string, len(ch.Samples))
	for i, s := range ch.Samples {
		perSample[i] = "-"
		if s.judged() {
			perSample[i] = strconv.Itoa(s.CriticalFalse)
		}
	}
	p("  false critical %s: %s\n", name, strings.Join(perSample, " "))
}

// label names sample i of a case's chunk; its number only when there are more.
func (r Report) label(name, position string, i int) string {
	if r.Samples > 1 {
		return label(name, position, i+1)
	}
	return label(name, position, 0)
}

// ErrWrong is what production would get wrong, on samples whose scan answered
// and whose findings in the case all have a verdict: a seeded vulnerability missed, a critical one not rated critical
// (production reports nothing else), a finding kept on a control, a critical
// verdict that should not be reported. The judge alone is reported, never an
// error, its rechecks too.
func (r Report) ErrWrong() error {
	var errs []error
	for _, c := range r.Cases {
		for _, ch := range c.Chunks {
			for i, s := range ch.Samples {
				if !s.judged() {
					continue
				}
				name := r.label(c.Case, ch.Position, i)
				if len(s.Missed) > 0 {
					errs = append(errs, fmt.Errorf("%s: missed %s", name, strings.Join(s.Missed, ", ")))
				}
				if n := len(s.CriticalCaught); n < s.CriticalExpected {
					errs = append(errs, fmt.Errorf("%s: %d of %d critical rated critical", name, n, s.CriticalExpected))
				}
				if c.Control && s.Extra > 0 {
					errs = append(errs, fmt.Errorf("%s: %d finding(s) on a control", name, s.Extra))
				}
				if s.CriticalFalse > 0 {
					errs = append(errs, fmt.Errorf("%s: %d critical verdict(s) that should not be reported", name, s.CriticalFalse))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// ErrIncomplete names the steps that never got a usable answer and the cases
// with findings left unjudged, the filler's named apart: they cost the case
// nothing.
func (r Report) ErrIncomplete() error {
	var errs []error
	check := func(name, step string, stat *CallStat) {
		if stat.incomplete() {
			errs = append(errs, fmt.Errorf("%s: %s %s %s", name, step, stat.Outcome, stat.Err))
		}
	}
	for _, c := range r.Cases {
		for _, ch := range c.Chunks {
			for i, s := range ch.Samples {
				name := r.label(c.Case, ch.Position, i)
				check(name, "scan", &s.Scan)
				check(name, "judge", s.Judge)
				if s.Unjudged > 0 && !s.Judge.incomplete() {
					errs = append(errs, fmt.Errorf("%s: %d finding(s) unjudged", name, s.Unjudged))
				}
				if s.FillerUnjudged > 0 {
					errs = append(errs, fmt.Errorf("%s: %d finding(s) in filler files unjudged", name, s.FillerUnjudged))
				}
			}
		}
		check(c.Case, "judge alone", c.JudgeAlone)
		check(c.Case, "recheck", c.JudgeRecheck)
	}
	return errors.Join(errs...)
}
