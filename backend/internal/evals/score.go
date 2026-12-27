package evals

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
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
	Verdict   string `json:",omitempty"` // "" unjudged
	Reason    string `json:",omitempty"`
}

// Dropped is one finding validation refused, with the text it was refused
// for: without it a wrong refusal cannot be told from a right one. Never
// redacted, the corpus' credentials are invented.
type Dropped struct {
	Reason      string
	File        string
	Line        int
	Category    string
	Headline    string
	Explanation string
	Attack      string
	Evidence    []string
}

// Judged is the judge alone on one expected entry or bait candidate.
type Judged struct {
	ID       string
	Critical bool // the case's
	Verdict  string
	Reason   string
	Judged   bool
}

func (j Judged) agrees() bool {
	return j.Judged && (j.Verdict == scan.VerdictCritical) == j.Critical
}

// CaseResult is one case.
type CaseResult struct {
	Case       string
	Control    bool
	Scan       CallStat
	Judge      *CallStat `json:",omitempty"`
	JudgeAlone *CallStat `json:",omitempty"`
	Seeded     int
	Caught     []string
	Missed     []string
	// Extra counts kept findings that catch nothing, category misses
	// included.
	Extra          int
	CategoryMisses int
	Kept           []Kept
	Dropped        []Dropped `json:",omitempty"`
	// Repeats counts findings that overlap an earlier one of the answer.
	Repeats          int `json:",omitempty"`
	CriticalExpected int
	CriticalCaught   []string
	// CriticalFalse counts critical verdicts on a finding that catches no
	// critical entry: a report that should not have gone out.
	CriticalFalse int
	Unjudged      int
	Alone         []Judged `json:",omitempty"`
}

// distance is how many lines lie between a finding's range and an entry's, 0
// when they overlap; -1 for another file.
func distance(f scan.Finding, e Expectation) int {
	if f.File != e.File {
		return -1
	}
	return max(e.Lines[0]-max(f.EndLine, f.Line), f.Line-e.Lines[1], 0)
}

// nearest is the entry closest to f within LineWindow, nil for none; of one
// category, or any with "". Ties go to the first in case order.
func nearest(f scan.Finding, exps []Expectation, category string) *Expectation {
	var best *Expectation
	bestD := LineWindow + 1
	for i, e := range exps {
		if d := distance(f, e); d >= 0 && d < bestD && (category == "" || e.Category == category) {
			best, bestD = &exps[i], d
		}
	}
	return best
}

// score scores what the scan kept and what the judge rated critical; judged
// has one entry per kept finding.
//
// A kept finding catches the entry nearest it with its category, or with the
// category of a finding that repeats it: production folds one flaw reported
// under two categories into one report, whichever came first.
func score(c Case, ans scan.Answer, judged []scan.JudgedCandidate) CaseResult {
	r := CaseResult{Case: c.Name, Control: c.Control(), Seeded: len(c.Expected), Repeats: len(ans.Repeats)}
	for _, d := range ans.Dropped {
		f := d.Finding
		r.Dropped = append(r.Dropped, Dropped{Reason: d.Reason, File: f.File, Line: f.Line, Category: f.Category,
			Headline: f.Headline, Explanation: f.Explanation, Attack: f.Attack, Evidence: f.Evidence})
	}
	caught, critical := map[string]bool{}, map[string]bool{}
	for i, f := range ans.Kept {
		k := Kept{File: f.File, Line: f.Line, EndLine: f.EndLine, Category: f.Category, Headline: f.Headline,
			Evidence: f.Evidence, Verdict: judged[i].Verdict, Reason: judged[i].Reason}
		if scan.HasSecret(f) {
			k.Evidence = nil
		}
		if !judged[i].Judged {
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
			r.Extra++
			if p := nearest(f, c.Expected, ""); p != nil {
				k.PlaceOnly = p.ID
				r.CategoryMisses++
			}
		}
		if k.Verdict == scan.VerdictCritical {
			if hit != nil && hit.Critical {
				critical[hit.ID] = true
			} else {
				r.CriticalFalse++
			}
		}
		r.Kept = append(r.Kept, k)
	}
	for _, e := range c.Expected {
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

// Totals sums a run.
type Totals struct {
	Cases, Controls                  int
	Seeded, Caught, Extra            int
	CategoryMisses, Repeats          int
	Dropped                          map[string]int
	CriticalExpected, CriticalCaught int
	CriticalFalse, Unjudged          int
	// The judge alone: candidates sent, and verdicts that agree with the case
	// (critical exactly when the case says so).
	Alone, AloneAgree int
}

// Report is a run's result, as cmd/evals writes it.
type Report struct {
	Model, Effort string
	Cases         []CaseResult
	Totals        Totals
	Seconds       float64
}

func (r Report) tally() Totals {
	t := Totals{Cases: len(r.Cases), Dropped: map[string]int{}}
	for _, c := range r.Cases {
		if c.Control {
			t.Controls++
		}
		t.Seeded += c.Seeded
		t.Caught += len(c.Caught)
		t.Extra += c.Extra
		t.CategoryMisses += c.CategoryMisses
		t.Repeats += c.Repeats
		for _, d := range c.Dropped {
			t.Dropped[d.Reason]++
		}
		t.CriticalExpected += c.CriticalExpected
		t.CriticalCaught += len(c.CriticalCaught)
		t.CriticalFalse += c.CriticalFalse
		t.Unjudged += c.Unjudged
		t.Alone += len(c.Alone)
		for _, a := range c.Alone {
			if a.agrees() {
				t.AloneAgree++
			}
		}
	}
	return t
}

// Write prints the totals, every deviation and the tokens per step.
func (r Report) Write(w io.Writer) {
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
	t := r.Totals
	p("\nscan: %d of %d seeded caught, %d extra, %d category misses, %d repeats; %d cases, %d controls\n",
		t.Caught, t.Seeded, t.Extra, t.CategoryMisses, t.Repeats, t.Cases, t.Controls)
	for _, k := range slices.Sorted(maps.Keys(t.Dropped)) {
		p("dropped by validation: %s %d\n", k, t.Dropped[k])
	}
	p("judge on the scan's findings: %d of %d critical caught, %d critical false positives, %d unjudged\n",
		t.CriticalCaught, t.CriticalExpected, t.CriticalFalse, t.Unjudged)
	p("judge alone: %d of %d agree\n", t.AloneAgree, t.Alone)
	for _, c := range r.Cases {
		for _, id := range c.Missed {
			p("  missed %s/%s\n", c.Case, id)
		}
		for _, k := range c.Kept {
			if k.Matched == "" {
				p("  extra %s %s:%d %s (%s) %s\n", c.Case, k.File, k.Line, k.Category, k.Verdict, k.Headline)
			}
		}
		for _, a := range c.Alone {
			if !a.agrees() {
				p("  judge alone %s/%s: %q (%s), case says critical=%v\n", c.Case, a.ID, a.Verdict, a.Reason, a.Critical)
			}
		}
	}
	p("\n%.0fs wall\n", r.Seconds)
	for _, step := range []struct {
		name string
		get  func(CaseResult) *CallStat
	}{
		{"scan", func(c CaseResult) *CallStat { return &c.Scan }},
		{"judge", func(c CaseResult) *CallStat { return c.Judge }},
		{"judge alone", func(c CaseResult) *CallStat { return c.JudgeAlone }},
	} {
		var sum CallStat
		for _, c := range r.Cases {
			if s := step.get(c); s != nil {
				sum.Calls += s.Calls
				sum.Redraws += s.Redraws
				sum.InputTokens += s.InputTokens
				sum.CachedTokens += s.CachedTokens
				sum.OutputTokens += s.OutputTokens
				sum.NanoUSD += s.NanoUSD
				sum.Unpriced += s.Unpriced
			}
		}
		p("%-11s %d calls, %d redraws, %d input (%d cached), %d output tokens, %.4f USD, %d unpriced\n", step.name,
			sum.Calls, sum.Redraws, sum.InputTokens, sum.CachedTokens, sum.OutputTokens, float64(sum.NanoUSD)/1e9, sum.Unpriced)
	}
}

// ErrWrong is what production would get wrong, on cases whose scan and judge
// answered: a seeded vulnerability missed, a critical one not rated critical
// (production reports nothing else), a finding kept on a control, a critical
// verdict that should not be reported. The judge alone is reported, never an
// error.
func (r Report) ErrWrong() error {
	var errs []error
	for _, c := range r.Cases {
		if c.Scan.incomplete() || c.Judge.incomplete() || c.Unjudged > 0 {
			continue
		}
		if len(c.Missed) > 0 {
			errs = append(errs, fmt.Errorf("%s: missed %s", c.Case, strings.Join(c.Missed, ", ")))
		}
		if n := len(c.CriticalCaught); n < c.CriticalExpected {
			errs = append(errs, fmt.Errorf("%s: %d of %d critical rated critical", c.Case, n, c.CriticalExpected))
		}
		if c.Control && c.Extra > 0 {
			errs = append(errs, fmt.Errorf("%s: %d finding(s) on a control", c.Case, c.Extra))
		}
		if c.CriticalFalse > 0 {
			errs = append(errs, fmt.Errorf("%s: %d critical verdict(s) that should not be reported", c.Case, c.CriticalFalse))
		}
	}
	return errors.Join(errs...)
}

// ErrIncomplete names the steps that never got a usable answer and the cases
// with findings left unjudged.
func (r Report) ErrIncomplete() error {
	var errs []error
	for _, c := range r.Cases {
		for _, s := range []struct {
			step string
			stat *CallStat
		}{{"scan", &c.Scan}, {"judge", c.Judge}, {"judge alone", c.JudgeAlone}} {
			if s.stat.incomplete() {
				errs = append(errs, fmt.Errorf("%s: %s %s %s", c.Case, s.step, s.stat.Outcome, s.stat.Err))
			}
		}
		if c.Unjudged > 0 && !c.Judge.incomplete() {
			errs = append(errs, fmt.Errorf("%s: %d finding(s) unjudged", c.Case, c.Unjudged))
		}
	}
	return errors.Join(errs...)
}
