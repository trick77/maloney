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
}

// OtherCorpus reports whether the run is known to be of another corpus than
// the one of version with that many cases. A run without a version is when it
// had another number of cases; with the same number nothing is known.
func (r StoredRun) OtherCorpus(version string, cases int) bool {
	if r.Corpus != "" {
		return r.Corpus != version
	}
	return len(r.Cases) != cases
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
	// Not by name: "-2.json" sorts before the day's first, ".json".
	slices.SortFunc(out, func(a, b StoredRun) int {
		return cmp.Or(b.Date.Compare(a.Date), cmp.Compare(b.Number, a.Number), cmp.Compare(a.Model, b.Model), cmp.Compare(a.Effort, b.Effort))
	})
	return out, nil
}

// loadRun reads a result file named <date>-<model>-<effort>[-<number>].json.
// The model's own name holds dashes and digits, so the report says where the
// number starts.
func loadRun(name string, raw []byte) (StoredRun, error) {
	var s storedReport
	if err := json.Unmarshal(raw, &s); err != nil {
		return StoredRun{}, err
	}
	run := StoredRun{Report: s.report(), Number: 1}
	day, rest, ok := strings.Cut(strings.TrimSuffix(name, ".json"), "-"+run.Model+"-"+run.Effort)
	if !ok {
		return StoredRun{}, fmt.Errorf("the name lacks the report's model and effort, %s-%s", run.Model, run.Effort)
	}
	var err error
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
// names for the tokens and for the judge alone's count, no number of calls and
// no price.
type storedReport struct {
	Report
	Cases  []storedCase
	Totals struct {
		Totals
		AloneCandidates int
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

// report is the file in today's shape. What it never recorded stays zero: an
// old answer has no Rates, and the oldest no Calls.
func (s storedReport) report() Report {
	r := s.Report
	r.Totals = s.Totals.Totals
	r.Totals.Alone += s.Totals.AloneCandidates
	r.Cases = make([]CaseResult, len(s.Cases))
	for i, c := range s.Cases {
		r.Cases[i] = c.CaseResult
		r.Cases[i].JudgeAlone = c.JudgeAlone.stat()
		if c.Scan != nil {
			answer := c.Sample
			answer.Scan, answer.Judge = *c.Scan.stat(), c.Judge.stat()
			answer.CategoryMisses = int(c.CategoryMisses)
			r.Cases[i].Chunks = []ChunkResult{{Samples: []Sample{answer}}}
			r.Samples = 1
		}
	}
	return r
}
