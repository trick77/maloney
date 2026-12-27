package evals

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/prompts"
	"github.com/trick77/maloney/internal/scan"
)

// repoLine is every case's repository line: neutral, so a case's name never
// hints at what it seeds.
const repoLine = "EVAL/service @ 4f1c2e9a7b3d5e6f8a9b0c1d2e3f4a5b6c7d8e9f"

// maxRedraws is how often a call that gave no answer is made again.
const maxRedraws = 2

// rateLimitWait is the wait before the first redraw of a rate-limited call,
// doubled for the next.
const rateLimitWait = 15 * time.Second

// CallStat is one step's calls: a scan is one, a judge run up to
// scan.MaxJudgeRounds, each with its redraws. Tokens and cost are summed over
// all of them.
type CallStat struct {
	Outcome      string
	Err          string `json:",omitempty"`
	Calls        int
	Redraws      int `json:",omitempty"`
	Seconds      float64
	InputTokens  int64
	CachedTokens int64
	OutputTokens int64
	// NanoUSD sums the priced calls; Unpriced counts the answered ones with
	// no price, so a sum beside it is a floor.
	NanoUSD  int64 `json:",omitempty"`
	Unpriced int   `json:",omitempty"`
}

// incomplete reports a step that ended without a usable answer: an
// unparseable one is a failed call in production too, never a clean chunk.
func (s *CallStat) incomplete() bool {
	return s != nil && s.Outcome != llm.OutcomeOK.String()
}

func (s *CallStat) end(o llm.Outcome, err error) {
	s.Outcome = o.String()
	if err != nil {
		s.Err = err.Error()
	}
}

// drawer makes a call again while it gives no answer and making it again can
// change that, and books every try on stat.
type drawer struct {
	asker scan.Asker
	stat  *CallStat
}

func (d drawer) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	start := time.Now()
	defer func() { d.stat.Seconds += time.Since(start).Seconds() }()
	for n := 0; ; n++ {
		content, cost, outcome, err := d.asker.Ask(ctx, system, user, schema)
		d.stat.Calls++
		d.stat.InputTokens += deref(cost.InputTokens)
		d.stat.CachedTokens += deref(cost.CacheReadTokens)
		d.stat.OutputTokens += deref(cost.OutputTokens)
		d.stat.NanoUSD += deref(cost.NanoUSD)
		if cost.Answered && !cost.Priced() {
			d.stat.Unpriced++
		}
		if !redrawable(outcome, err) || n == maxRedraws || ctx.Err() != nil {
			return content, cost, outcome, err
		}
		if outcome == llm.OutcomeRateLimited {
			select {
			case <-ctx.Done():
				return content, cost, outcome, err
			case <-time.After(rateLimitWait << n):
			}
		}
		d.stat.Redraws++
	}
}

// redrawable reports whether the same call can end otherwise: not an answer,
// an overflow, a refused key or a spent budget. llm keeps the budget cap, a
// 429 too, apart from a rate limit by its outcome alone.
func redrawable(o llm.Outcome, err error) bool {
	switch o {
	case llm.OutcomeOK, llm.OutcomeTooLarge:
		return false
	case llm.OutcomeError:
		return !errors.Is(err, llmwire.ErrAuth) && !errors.Is(err, llmwire.ErrRateLimited)
	default:
		return true
	}
}

func deref(n *int64) int64 {
	if n == nil {
		return 0
	}
	return *n
}

// Options are what a run needs beside the cases.
type Options struct {
	Asker scan.Asker
	Count func(string) int
	// Budget is the judge's files budget (config.DefaultChunkTokens in
	// production).
	Budget int
	// Parallel is how many cases are in flight.
	Parallel int
	// Progress gets a line per finished case; nil for none.
	Progress io.Writer
}

// Run scores every case: the scan, the judge on what the scan kept, and the
// judge alone on the case's own claims. No repository profile: the prompts
// read as for a repository whose profile call failed.
func Run(ctx context.Context, opt Options, cases []Case) (Report, error) {
	start := time.Now()
	out := Report{Cases: make([]CaseResult, len(cases))}
	errs := make([]error, len(cases))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, max(1, opt.Parallel))
	for i, c := range cases {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			r, err := runCase(ctx, opt, c)
			mu.Lock()
			defer mu.Unlock()
			out.Cases[i], errs[i] = r, err
			if opt.Progress != nil && err == nil {
				_, _ = fmt.Fprintf(opt.Progress, "%-36s scan %s, caught %d/%d, critical %d/%d, %d false critical\n",
					r.Case, r.Scan.Outcome, len(r.Caught), r.Seeded, len(r.CriticalCaught), r.CriticalExpected, r.CriticalFalse)
			}
		})
	}
	wg.Wait()
	out.Seconds = time.Since(start).Seconds()
	out.Totals = out.tally()
	return out, errors.Join(errs...)
}

func runCase(ctx context.Context, opt Options, c Case) (CaseResult, error) {
	// Reads memory only. A run that is over still plans its queued cases, so
	// they end as incomplete beside the results already paid for.
	plan, err := files.Order(context.WithoutCancel(ctx), source{c})
	if err != nil {
		return CaseResult{Case: c.Name}, fmt.Errorf("%s: %w", c.Name, err)
	}
	shown := c.chunkFiles()
	paths := make([]string, len(shown))
	for i, f := range shown {
		paths[i] = f.Path
	}
	var stat CallStat
	res := scan.Scan(ctx, drawer{opt.Asker, &stat}, scan.Request{
		Prompt: scan.RenderScanPrompt(prompts.SecurityScan, repoLine, "", c.ecosystems(paths), shown)})
	stat.end(res.Outcome, res.Err)
	ans := scan.Settle(res.Findings, scan.IndexFiles(shown))

	cands := make([]scan.Candidate, len(ans.Kept))
	for i, f := range ans.Kept {
		cands[i] = scan.Candidate{ID: i + 1, Finding: f}
	}
	judged, judgeStat := judge(ctx, opt, c, plan, cands)
	r := score(c, ans, judged)
	r.Scan, r.Judge = stat, judgeStat

	alone, exps := aloneCandidates(c)
	judged, r.JudgeAlone = judge(ctx, opt, c, plan, alone)
	for i, e := range exps {
		j := judged[i]
		r.Alone = append(r.Alone, Judged{ID: e.ID, Critical: e.Critical, Verdict: j.Verdict, Reason: j.Reason, Judged: j.Judged})
	}
	return r, nil
}

// judge is one judge run over cands, one entry per candidate; no call and a
// nil stat without any.
func judge(ctx context.Context, opt Options, c Case, plan *files.Plan, cands []scan.Candidate) ([]scan.JudgedCandidate, *CallStat) {
	if len(cands) == 0 {
		return nil, nil
	}
	var paths []string
	for _, cd := range cands {
		paths = append(paths, cd.Finding.File)
	}
	stat := &CallStat{}
	run := scan.Judge(ctx,
		scan.JudgeDeps{Asker: drawer{opt.Asker, stat}, Plan: plan, Read: chunk.SourceReader(source{c}), Count: opt.Count},
		scan.JudgeRequest{Candidates: cands, Ecosystems: c.ecosystems(paths), Budget: opt.Budget})
	if n := len(run.Calls); n > 0 {
		stat.end(run.Calls[n-1].Outcome, run.Calls[n-1].Err)
	} else {
		// Nothing fit the budget.
		stat.end(llm.OutcomeTooLarge, run.Err)
	}
	return run.Judged, stat
}

// aloneCandidates is every expected entry and bait candidate of the case as a
// judge candidate: the claim as written, the evidence the first non-blank
// lines of its range.
func aloneCandidates(c Case) ([]scan.Candidate, []Expectation) {
	exps := slices.Concat(c.Expected, c.JudgeCandidates)
	content := map[string][]string{}
	for _, f := range c.Files {
		content[f.Path] = contentLines(f.Content)
	}
	cands := make([]scan.Candidate, len(exps))
	for i, e := range exps {
		var ev []string
		for _, l := range content[e.File][e.Lines[0]-1 : e.Lines[1]] {
			if strings.TrimSpace(l) != "" && len(ev) < scan.MaxEvidence {
				ev = append(ev, l)
			}
		}
		cands[i] = scan.Candidate{ID: i + 1, Finding: scan.Finding{
			File: e.File, Line: e.Lines[0], EndLine: e.Lines[1], Category: e.Category,
			Headline: e.Headline, Explanation: e.Headline, Attack: e.Attack, Evidence: ev,
		}}
	}
	return cands, exps
}
