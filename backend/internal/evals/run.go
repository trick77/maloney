package evals

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/chunk"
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

// fixShare is the share of the chunk size a fix call may show of a finding's
// file: the tenth production gives it (fixShare in internal/run/fix.go).
const fixShare = 10

// CallStat is one step's calls: a scan is one, a judge run up to
// scan.MaxJudgeRounds, the fix step one per critical finding, each with its
// redraws. Tokens and cost are summed over all of them.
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
		s.Err = publicErr(err)
	}
}

// with is s, nil for none yet, and one more call of its step. The first failure
// stays the step's outcome: the calls are independent, and a later answer does
// not make up for it.
func (s *CallStat) with(o CallStat) *CallStat {
	if s == nil {
		return &o
	}
	s.add(&o)
	if !s.incomplete() {
		s.Outcome, s.Err = o.Outcome, o.Err
	}
	return s
}

// drawer makes a call again while it gives no answer and making it again can
// change that, and books every try on stat. A call that ctx's end leaves without
// its answer it reports to guard, if any.
type drawer struct {
	asker scan.Asker
	stat  *CallStat
	guard *guard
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
		if !redrawable(outcome, err) {
			return content, cost, outcome, err
		}
		if ctx.Err() != nil {
			d.guard.cutShort()
			return content, cost, outcome, err
		}
		if n == maxRedraws {
			return content, cost, outcome, err
		}
		if outcome == llm.OutcomeRateLimited {
			select {
			case <-ctx.Done():
				d.guard.cutShort()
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
	// production); in a padded chunk it is the chunk's size.
	Budget int
	// Pad fills a seeded case's chunk up to production size, once per
	// position; nil scans every case alone.
	Pad *Pad
	// Samples is how many answers each chunk gets, 0 is one. Each has its own
	// judge run.
	Samples int
	// Parallel is how many chunks are in flight, each with one answer at a
	// time; a case's judge alone counts as a chunk, its recheck too.
	Parallel int
	// Progress gets a line per finished answer; nil for none.
	Progress io.Writer
	// Limits, when not nil, make a run that is cut short an error, by them or by
	// its ctx's end: *StoppedError. One that has all its answers by then is not
	// cut short. Without, it reports what it has.
	Limits *Limits

	guard *guard // Run's, with Limits
}

// drawer asks for one step, booked on stat.
func (o Options) drawer(stat *CallStat) drawer {
	return drawer{asker: o.Asker, stat: stat, guard: o.guard}
}

// chunkTokens is the chunk size ch's judge and fix calls go by: production has
// one size for all.
func (o Options) chunkTokens(ch shownChunk) int {
	if ch.position != "" {
		return o.Pad.ChunkTokens
	}
	return o.Budget
}

// Run scores every case: per chunk and answer the scan, the judge on what the
// scan kept and the fix calls for what that rated critical, and once the judge
// alone on the case's own claims and on its findings to recheck, a judge run
// each. No repository profile: the prompts read as for a repository whose
// profile call failed.
//
// Every chunk is built before the first call: an error costs nothing.
func Run(ctx context.Context, opt Options, cases []Case) (Report, error) {
	start := time.Now()
	chunks, alone := make([][]shownChunk, len(cases)), make([]shownChunk, len(cases))
	rechecks := make([][]scan.Candidate, len(cases))
	var errs []error
	for i, c := range cases {
		var err error
		if alone[i], err = newChunk(opt, c.Files); err == nil {
			chunks[i], err = chunksOf(opt.Pad, c, alone[i])
		}
		if err == nil {
			rechecks[i], err = recheckCandidates(c)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.Name, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return Report{}, err
	}

	if opt.Limits != nil {
		var stop context.CancelCauseFunc
		ctx, stop = context.WithCancelCause(ctx)
		defer stop(nil)
		opt.guard = &guard{asker: opt.Asker, limits: *opt.Limits, stop: stop}
		opt.Asker = opt.guard
	}

	out := Report{Pad: opt.Pad, FixMeasured: true, Samples: max(1, opt.Samples), Cases: make([]CaseResult, len(cases))}
	var answered atomic.Int64
	var progress sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, max(1, opt.Parallel))
	inSlot := func(job func()) {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			job()
		})
	}
	for i, c := range cases {
		r := &out.Cases[i]
		*r = CaseResult{Case: c.Name, Control: c.Control() && !c.Twin(), Real: c.Source != nil, Fixed: c.Twin(),
			Chunks: make([]ChunkResult, len(chunks[i]))}
		for k, ch := range chunks[i] {
			inSlot(func() {
				res := ChunkResult{Position: ch.position, Tokens: ch.tokens, FillerFiles: ch.filler}
				// One after the other: the provider's prompt cache then holds
				// the chunk from the second answer on.
				for n := range out.Samples {
					if opt.guard != nil && ctx.Err() != nil {
						opt.guard.cutShort()
						return
					}
					s := runSample(ctx, opt, c, ch)
					res.Samples = append(res.Samples, s)
					if s.answered() {
						answered.Add(1)
					}
					if opt.Progress == nil || opt.guard.isCut() {
						continue
					}
					progress.Lock()
					_, _ = fmt.Fprintf(opt.Progress, "%-36s scan %s, caught %d/%d, critical %d/%d, %d false critical\n",
						out.label(c.Name, ch.position, n), s.Scan.Outcome, len(s.Caught), s.Seeded,
						len(s.CriticalCaught), s.CriticalExpected, s.CriticalFalse)
					progress.Unlock()
				}
				res.Rates = rates(c, res.Samples)
				r.Chunks[k] = res
			})
		}
		if c.judgedAlone() {
			inSlot(func() { r.Alone, r.JudgeAlone = judgeAlone(ctx, opt, c, alone[i]) })
		}
		if len(rechecks[i]) > 0 {
			inSlot(func() { r.Recheck, r.JudgeRecheck = recheck(ctx, opt, c, alone[i], rechecks[i]) })
		}
	}
	wg.Wait()
	if opt.guard.isCut() {
		of := 0
		for _, ch := range chunks {
			of += len(ch) * out.Samples
		}
		return Report{}, opt.guard.stopped(context.Cause(ctx), int(answered.Load()), of)
	}
	out.Seconds = time.Since(start).Seconds()
	out.Totals = out.tally()
	return out, nil
}

// label names a case's chunk in the output, and one answer on it; 0 for none.
func label(name, position string, answer int) string {
	var parts []string
	if position != "" {
		parts = append(parts, position)
	}
	if answer > 0 {
		parts = append(parts, fmt.Sprintf("answer %d", answer))
	}
	if len(parts) == 0 {
		return name
	}
	return name + " (" + strings.Join(parts, ", ") + ")"
}

// scanFiles is one scan of fs with c's notes, booked on stat, and what
// validation keeps of it.
func scanFiles(ctx context.Context, opt Options, c Case, fs source, stat *CallStat) (scan.Result, scan.Answer) {
	shown := chunkFiles(fs)
	paths := make([]string, len(shown))
	for i, f := range shown {
		paths[i] = f.Path
	}
	res := scan.Scan(ctx, opt.drawer(stat), scan.Request{
		Prompt: scan.RenderScanPrompt(prompts.SecurityScan, repoLine, "", scan.NewNotes(c.Context), fs.ecosystems(paths), shown)})
	return res, scan.Settle(res.Findings, scan.IndexFiles(shown))
}

// runSample is one scan of the chunk, the judge on what it kept and the fix
// calls for what that rated critical.
func runSample(ctx context.Context, opt Options, c Case, ch shownChunk) Sample {
	var stat CallStat
	res, ans := scanFiles(ctx, opt, c, ch.files, &stat)
	stat.end(res.Outcome, res.Err)

	cands := make([]scan.Candidate, len(ans.Kept))
	for i, f := range ans.Kept {
		cands[i] = scan.Candidate{ID: i + 1, Finding: f}
	}
	judged, judgeStat := judge(ctx, opt, c, ch, cands)
	s := score(c, ch.position != "", ans, judged)
	s.Scan, s.Judge = stat, judgeStat
	proposeFixes(ctx, opt, c, ch, ans, judged, &s)
	return s
}

// proposeFixes asks for a patch proposal for each finding in the case's files
// the judge rated critical, one call each, and records on s what came of it. As
// in production a withheld one (scan.FixWithheld) gets none. s is score's for
// ans and judged.
func proposeFixes(ctx context.Context, opt Options, c Case, ch shownChunk, ans scan.Answer, judged []scan.JudgedCandidate, s *Sample) {
	kept := s.Kept // the findings in the case's files, in ans' order
	for i, f := range ans.Kept {
		if !c.has(f.File) {
			continue
		}
		entry := kept[0].Matched
		kept = kept[1:]
		if judged[i].Verdict != scan.VerdictCritical || scan.FixWithheld(f) {
			continue
		}
		at := slices.IndexFunc(c.Files, func(of File) bool { return of.Path == f.File })
		var stat CallStat
		res := scan.ProposeFix(ctx, opt.drawer(&stat), scan.FixRequest{Finding: f, Proof: judged[i].Proof,
			Ecosystems: ch.files.ecosystems([]string{f.File}), Content: c.Files[at].Content,
			Budget: opt.chunkTokens(ch) / fixShare, Count: opt.Count})
		out := FixOutcome{File: f.File, Line: f.Line, Entry: entry, Status: res.Fix.Status, Reason: res.Fix.Reason}
		if !res.Asked {
			out.Status = scan.FixSkipped
			s.Fixes = append(s.Fixes, out)
			continue
		}
		stat.end(res.Outcome, res.Err)
		s.Fix = s.Fix.with(stat)
		if res.Fix.Status == scan.FixProposed && entry != "" {
			var again CallStat
			out.StillCaught = stillCaught(ctx, opt, withFix(c, at, res.Fix), entry, &again)
			s.Rescan = s.Rescan.with(again)
		}
		s.Fixes = append(s.Fixes, out)
	}
}

// stillCaught scans the patched case once more, its own files alone, and
// reports whether a finding validation keeps catches the entry; nil when the
// scan gave no answer. No judge: the question is what the scan sees.
func stillCaught(ctx context.Context, opt Options, c Case, entry string, stat *CallStat) *bool {
	res, ans := scanFiles(ctx, opt, c, c.Files, stat)
	stat.end(res.Outcome, res.Err)
	if stat.incomplete() {
		return nil
	}
	s := score(c, false, ans, make([]scan.JudgedCandidate, len(ans.Kept)))
	// An entry outside the scan's categories is never in Caught.
	caught := slices.Contains(s.Caught, entry) || slices.Contains(s.OutsideLocated, entry)
	return &caught
}

// withFix is the case with fix applied to its file at, and its entries' places
// in that file where they are then. A copy: c is shared by every sample.
func withFix(c Case, at int, fix scan.Fix) Case {
	path := c.Files[at].Path
	c.Files = slices.Clone(c.Files)
	c.Files[at].Content = scan.ApplyFix(c.Files[at].Content, fix)
	c.Expected = slices.Clone(c.Expected)
	for i := range c.Expected {
		e := &c.Expected[i]
		if e.File == path {
			e.Lines = movedLines(e.Lines, fix)
		}
		e.Also = slices.Clone(e.Also)
		for k := range e.Also {
			if e.Also[k].File == path {
				e.Also[k].Lines = movedLines(e.Also[k].Lines, fix)
			}
		}
	}
	return c
}

// movedLines is where lines are once fix is applied: below the replaced ones
// they move by what the patch adds or takes away. A range that overlaps them
// covers the whole replacement too: its code may stand anywhere in there now,
// and a patch that only pushed the flaw away would pass for one that removed it.
func movedLines(lines [2]int, fix scan.Fix) [2]int {
	last := fix.Line + strings.Count(fix.Replacement, "\n") // of the replacement
	delta := last - fix.EndLine
	switch {
	case lines[0] > fix.EndLine:
		return [2]int{lines[0] + delta, lines[1] + delta}
	case lines[1] < fix.Line:
		return lines
	}
	return [2]int{min(lines[0], fix.Line), max(last, lines[1]+delta)}
}

// judgeAlone rates the case's own claims in ch, the case unpadded.
func judgeAlone(ctx context.Context, opt Options, c Case, ch shownChunk) ([]Judged, *CallStat) {
	cands, exps := aloneCandidates(c)
	judged, stat := judge(ctx, opt, c, ch, cands)
	out := make([]Judged, len(exps))
	for i, e := range exps {
		j := judged[i]
		out[i] = Judged{ID: e.ID, Critical: e.Critical, Bait: i >= len(c.Expected), Outside: e.Outside, Verdict: j.Verdict, Reason: j.Reason, Judged: j.Judged}
	}
	return out, stat
}

// recheck rates the case's earlier findings, cands one per entry, in ch, the
// case unpadded.
func recheck(ctx context.Context, opt Options, c Case, ch shownChunk, cands []scan.Candidate) ([]RecheckResult, *CallStat) {
	judged, stat := judge(ctx, opt, c, ch, cands)
	out := make([]RecheckResult, len(c.Recheck))
	for i, e := range c.Recheck {
		j := judged[i]
		out[i] = RecheckResult{ID: e.ID, Holds: e.Holds, Verdict: j.Verdict, Reason: j.Reason, Judged: j.Judged}
	}
	return out, stat
}

// recheckCandidates is every entry to recheck as a judge candidate, as it
// stands in the case's files now.
func recheckCandidates(c Case) ([]scan.Candidate, error) {
	cands := make([]scan.Candidate, len(c.Recheck))
	for i, e := range c.Recheck {
		f, ok := c.standing(e)
		if !ok {
			return nil, fmt.Errorf("%s: no evidence line is left in %s", e.ID, e.File)
		}
		cands[i] = scan.Candidate{ID: i + 1, Finding: f}
	}
	return cands, nil
}

// judge rates cands, c's in ch, whose ids count from 1, one entry per
// candidate; no call and a nil stat without any. As in production, what a
// judge run had no room to show goes into the next one: a padded chunk's
// findings can sit in more files than one run shows.
func judge(ctx context.Context, opt Options, c Case, ch shownChunk, cands []scan.Candidate) ([]scan.JudgedCandidate, *CallStat) {
	if len(cands) == 0 {
		return nil, nil
	}
	budget := opt.chunkTokens(ch)
	stat := &CallStat{}
	deps := scan.JudgeDeps{Asker: opt.drawer(stat), Plan: ch.plan, Read: chunk.SourceReader(ch.files), Count: opt.Count}
	out := make([]scan.JudgedCandidate, len(cands))
	for i, cd := range cands {
		out[i] = scan.JudgedCandidate{Candidate: cd}
	}
	for left := cands; len(left) > 0; {
		var paths []string
		for _, cd := range left {
			paths = append(paths, cd.Finding.File)
		}
		run := scan.Judge(ctx, deps, scan.JudgeRequest{Candidates: left, Notes: scan.NewNotes(c.Context),
			Ecosystems: ch.files.ecosystems(paths), Budget: budget})
		for _, j := range run.Judged {
			out[j.Candidate.ID-1] = j
		}
		n := len(run.Calls)
		if n == 0 {
			// Nothing of the rest fits the budget. Verdicts given before stand,
			// the rest stays unjudged.
			if stat.Calls == 0 {
				stat.end(llm.OutcomeTooLarge, run.Err)
			}
			break
		}
		stat.end(run.Calls[n-1].Outcome, run.Calls[n-1].Err)
		if stat.incomplete() {
			break
		}
		left = nil
		for _, id := range run.NotShown {
			left = append(left, cands[id-1])
		}
	}
	return out, stat
}

// aloneCandidates is every expected entry and bait candidate of the case as a
// judge candidate: the claim as written, the evidence the first non-blank
// lines of its range, the related files as a scan's finding names them.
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
			Related: e.Related,
		}}
	}
	return cands, exps
}
