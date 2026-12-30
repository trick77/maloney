package evals

import (
	"cmp"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed results/*.json
var resultsFS embed.FS

// StoredRun is a recorded run: its report, and the day and the run of that day
// its file name gives.
type StoredRun struct {
	Report
	Date   time.Time // midnight UTC
	Number int       // from 1
	// ID is <date>-<number>, with model and effort between them for runs of
	// several models that share both.
	ID string
	// RepeatsUnknown: the file has no count of repeats, Totals.Repeats is no
	// zero.
	RepeatsUnknown bool
}

// StoredRuns are the runs recorded in results, newest first.
func StoredRuns() ([]StoredRun, error) {
	names, err := fs.Glob(resultsFS, "results/*.json")
	if err != nil {
		return nil, err
	}
	out := make([]StoredRun, 0, len(names))
	for _, name := range names {
		raw, err := resultsFS.ReadFile(name)
		if err != nil {
			return nil, err
		}
		run, err := loadRun(path.Base(name), raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, run)
	}
	arrange(out)
	return out, nil
}

// arrange sorts the runs, newest first, and gives them their IDs. Not by file
// name: "-2.json" sorts before the day's first, ".json".
func arrange(runs []StoredRun) {
	slices.SortFunc(runs, func(a, b StoredRun) int {
		return cmp.Or(b.Date.Compare(a.Date), cmp.Compare(b.Number, a.Number), cmp.Compare(a.Model, b.Model), cmp.Compare(a.Effort, b.Effort))
	})
	same := func(i, j int) bool {
		return j >= 0 && j < len(runs) && runs[i].Date.Equal(runs[j].Date) && runs[i].Number == runs[j].Number
	}
	for i := range runs {
		r := &runs[i]
		r.ID = r.Date.Format(time.DateOnly) + "-"
		if same(i, i-1) || same(i, i+1) {
			r.ID += r.Model + "-" + r.Effort + "-"
		}
		r.ID += strconv.Itoa(r.Number)
	}
}

// fileSafe is a model's or an effort's name in a file's: every character but
// ASCII letters, digits, ".", "_" and "-" is a "-".
func fileSafe(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' {
			return r
		}
		return '-'
	}, name)
}

// loadRun reads a result file named <date>-<model>-<effort>[-<number>].json,
// the two names as fileSafe has them.
// The model's own name holds dashes and digits, so the report says where the
// number starts.
func loadRun(name string, raw []byte) (StoredRun, error) {
	var s storedReport
	if err := json.Unmarshal(raw, &s); err != nil {
		return StoredRun{}, err
	}
	report, err := s.report()
	if err != nil {
		return StoredRun{}, err
	}
	run := StoredRun{Report: report, Number: 1, RepeatsUnknown: s.Totals.Repeats == nil}
	of := "-" + fileSafe(run.Model) + "-" + fileSafe(run.Effort)
	day, rest, ok := strings.Cut(strings.TrimSuffix(name, ".json"), of)
	if !ok {
		return StoredRun{}, fmt.Errorf("the name lacks the report's model and effort, %s", of[1:])
	}
	if run.Date, err = time.Parse(time.DateOnly, day); err != nil {
		return StoredRun{}, err
	}
	if rest != "" {
		n, dashed := strings.CutPrefix(rest, "-")
		if run.Number, err = strconv.Atoi(n); !dashed || err != nil || run.Number < 2 {
			return StoredRun{}, fmt.Errorf("%q is no run number", rest)
		}
	}
	return run, nil
}

// storedReport is a result file of any age. Up to 2026-12-27 a case was its
// one answer, with a sample's fields on it. 2026-12-14 is older still: other
// names for the tokens and for the judge alone's count, no repeats, no number
// of calls and no price.
type storedReport struct {
	Report
	Cases  []storedCase
	Totals struct {
		Totals
		AloneCandidates int
		Repeats         *int
	}
}

type storedCase struct {
	CaseResult
	Sample
	Scan, Judge, JudgeAlone *storedStat
	CategoryMisses          storedCount
}

// storedCount is a count, in the oldest file the list of what it counts.
type storedCount int

func (n *storedCount) UnmarshalJSON(raw []byte) error {
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		*n = storedCount(len(list))
		return nil
	}
	return json.Unmarshal(raw, (*int)(n))
}

type storedStat struct {
	CallStat
	PromptTokens, CompletionTokens int64
}

func (s *storedStat) stat() *CallStat {
	if s == nil {
		return nil
	}
	out := s.CallStat
	out.InputTokens += s.PromptTokens
	out.OutputTokens += s.CompletionTokens
	return &out
}

// entries are an old answer's seeded entries as rates takes them. Which are
// critical it has by count alone: enough, no old case has more than one.
func (s Sample) entries() []Expectation {
	out := make([]Expectation, 0, len(s.Caught)+len(s.Missed))
	for _, id := range slices.Concat(s.Caught, s.Missed) {
		out = append(out, Expectation{ID: id, Critical: s.CriticalExpected == s.Seeded || slices.Contains(s.CriticalCaught, id)})
	}
	return out
}

// markBaits sets Bait on the claims whose file does not have it, from what the
// file records of the case: the judge alone was sent the seeded entries and the
// baits, so a claim that is no seeded entry is a bait, and so is every claim of
// a control. Not from the corpus, which may have changed since the run. A case
// with neither a control's mark nor a seeded entry on record tells nothing:
// BaitUnknown. A critical claim is never a bait.
//
// It returns how many of these claims were left open. Files without Bait count
// them as agreement.
func (c *CaseResult) markBaits() (leftOpen int) {
	seeded := map[string]bool{}
	for _, ch := range c.Chunks {
		for _, r := range ch.Rates {
			seeded[r.ID] = true
		}
	}
	for i := range c.Alone {
		j := &c.Alone[i]
		if j.Bait || j.Critical || seeded[j.ID] {
			continue
		}
		j.Bait = c.Control || len(seeded) > 0
		j.BaitUnknown = !j.Bait
		if j.Judged && j.undecided() {
			leftOpen++
		}
	}
	return leftOpen
}

// report is the file in today's shape, an old answer's Rates taken from the
// answer. What it never recorded stays zero: the oldest has no Calls.
//
// AloneAgree is by today's rule. The recorded one may be higher by the baits
// left open that markBaits found, by nothing else.
func (s storedReport) report() (Report, error) {
	r := s.Report
	r.Totals = s.Totals.Totals
	r.Totals.Alone += s.Totals.AloneCandidates
	if n := s.Totals.Repeats; n != nil {
		r.Totals.Repeats = *n
	}
	r.Cases = make([]CaseResult, len(s.Cases))
	leftOpen := 0
	for i, c := range s.Cases {
		r.Cases[i] = c.CaseResult
		r.Cases[i].JudgeAlone = c.JudgeAlone.stat()
		if c.Scan != nil {
			answer := c.Sample
			answer.Scan, answer.Judge = *c.Scan.stat(), c.Judge.stat()
			answer.CategoryMisses = int(c.CategoryMisses)
			samples := []Sample{answer}
			r.Cases[i].Chunks = []ChunkResult{{Samples: samples, Rates: rates(Case{Expected: answer.entries()}, samples)}}
			r.Samples = 1
		}
		leftOpen += r.Cases[i].markBaits()
	}
	agree := r.Claims().Right
	if r.Totals.AloneAgree != agree+leftOpen {
		return Report{}, fmt.Errorf("%d claims recorded as agreed, the cases have %d and %d baits left open", r.Totals.AloneAgree, agree, leftOpen)
	}
	r.Totals.AloneAgree = agree
	return r, nil
}
