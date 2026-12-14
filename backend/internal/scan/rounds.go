package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/prompts"
)

// MaxJudgeRounds is the most judge calls one run makes: the first, and up to
// two more that show what the judge asked for.
const MaxJudgeRounds = 3

// neighbourShare caps one neighbour file at this share of the budget: a
// large service shows its first lines, not the whole budget.
const neighbourShare = 4

// Asker is the model call: *llm.Client is one; tests script it.
type Asker interface {
	Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error)
}

var _ Asker = (*llm.Client)(nil)

// JudgeDeps is what a judge run reads and calls.
type JudgeDeps struct {
	Asker Asker
	// Plan resolves related and needed names to scanned files; nil shows no
	// neighbours.
	Plan *files.Plan
	// Read returns a file's text at the scanned commit
	// (chunk.SourceReader).
	Read chunk.Reader
	// Count counts tokens; the files block is counted as chunk.RenderedCost
	// counts it.
	Count func(string) int
	// Template is the judge template; "" means prompts.SecurityJudge.
	Template string
}

// JudgeRequest is one judge run's input.
type JudgeRequest struct {
	Candidates []Candidate
	// Profile is the repository profile as text (RenderProfile), "" for
	// none.
	Profile    string
	Ecosystems []files.Ecosystem
	// Budget is the tokens the files block may take, every round.
	Budget int
}

// JudgeCall is one round's call, in order: the caller writes one calls row
// per entry, kind judge, round Round. Asked are the candidate ids the round
// showed, Files the paths it showed, in prompt order.
type JudgeCall struct {
	Round   int
	Outcome llm.Outcome
	Cost    llm.CallCost
	Err     error
	Asked   []int
	Files   []string
}

// JudgeRun is one judge run. Judged holds one entry per candidate, in input
// order; Judged false is a candidate to leave unjudged, for a later run:
// its file was not shown (NotShown) or a call failed before it got a
// verdict.
//
// Err is a source that answers no read any more (gitrepo.ErrReaderBroken):
// the run stopped at the read, verdicts given before it stand, every other
// candidate is Judged false. Run them again on a fresh source.
type JudgeRun struct {
	Calls    []JudgeCall
	Judged   []JudgedCandidate
	NotShown []int
	Err      error
}

// Judge rates the candidates in up to MaxJudgeRounds calls.
//
// Round 1 shows the candidates' own files (judgePaths, at most
// maxJudgeFiles; whole when they take at most half the budget, else
// judgeContext lines around each candidate), then the neighbours each
// candidate's related names resolve to (files.Plan.Resolve from its file),
// every candidate's first hit before any second one, each whole or cut to
// its first lines, within the budget. A candidate whose file is beyond the cap or unreadable, or every
// candidate when their own files alone exceed the budget, is NotShown and
// never asked about.
//
// A verdict is final. A candidate the judge leaves without one and with a
// need goes on, if its names resolve to files not shown yet: the next round
// shows the still-open candidates with everything shown so far plus the new
// files; when the budget is full, a new file replaces the neighbours least
// wanted by the open candidates. A candidate left without a verdict and
// without a need, or open when nothing new can be shown or the last round is
// over, gets not_critical with ReasonUndecided. A failed call (any outcome
// but OK, an unparseable answer included) ends the run: the candidates
// without a verdict stay Judged false; so does a read from a broken source,
// which sets Err. The same inputs give the same prompts.
func Judge(ctx context.Context, deps JudgeDeps, req JudgeRequest) JudgeRun {
	run := JudgeRun{Judged: make([]JudgedCandidate, len(req.Candidates))}
	pos := map[int]int{}
	for i, c := range req.Candidates {
		run.Judged[i] = JudgedCandidate{Candidate: c}
		pos[c.ID] = i
	}
	tpl := deps.Template
	if tpl == "" {
		tpl = prompts.SecurityJudge
	}
	cost := chunk.RenderedCost(deps.Count)

	paths, in, _ := judgePaths(req.Candidates, maxJudgeFiles)
	contents := map[string]string{}
	for _, p := range paths {
		text, err := deps.Read(ctx, p)
		if errors.Is(err, gitrepo.ErrReaderBroken) {
			// Not this file's fault: every file after it would read as
			// unreadable too, and its candidates as NotShown.
			run.Err = fmt.Errorf("judge: %w", err)
			return run
		}
		if err == nil {
			contents[p] = text
		}
	}
	in = slices.DeleteFunc(in, func(c Candidate) bool { _, ok := contents[c.Finding.File]; return !ok })
	base, baseCost := candidateFiles(paths, contents, in, req.Budget, cost, deps.Count)
	if len(in) == 0 || baseCost > req.Budget {
		in = nil
	}
	for _, c := range req.Candidates {
		if !slices.ContainsFunc(in, func(x Candidate) bool { return x.ID == c.ID }) {
			run.NotShown = append(run.NotShown, c.ID)
		}
	}
	if len(in) == 0 {
		return run
	}

	nb := &neighbours{deps: deps, cost: cost, room: req.Budget - baseCost, perFile: req.Budget / neighbourShare,
		tried: map[string]bool{}}
	for p := range contents {
		nb.tried[p] = true
	}
	// Interleaved: every candidate's best hit first, then every second one,
	// so the first candidate cannot take every slot.
	hits := make([][]string, len(in))
	most := 0
	for i, c := range in {
		hits[i] = nb.resolve(c.Finding.Related, c.Finding.File)
		most = max(most, len(hits[i]))
	}
	var wants []want
	for k := range most {
		for i, c := range in {
			if k < len(hits[i]) {
				wants = append(wants, want{path: hits[i][k], owner: c.ID})
			}
		}
	}
	nb.add(ctx, wants, nil)
	if nb.err != nil {
		run.Err = nb.err
		return run
	}

	open := in
	lower := func(ids []Candidate) {
		for _, c := range ids {
			run.Judged[pos[c.ID]] = JudgedCandidate{Candidate: c, Verdict: VerdictNotCritical, Reason: ReasonUndecided, Judged: true}
		}
	}
	for round := 1; ; round++ {
		shown := append(slices.Clone(base), nb.files()...)
		prompt := RenderSecurityJudgePrompt(tpl, req.Profile, req.Ecosystems, open, shown)
		content, c, outcome, err := deps.Asker.Ask(ctx, SystemMessage, prompt, JudgeSchema())
		call := JudgeCall{Round: round, Outcome: outcome, Cost: c, Err: err, Files: shownPaths(shown)}
		for _, o := range open {
			call.Asked = append(call.Asked, o.ID)
		}
		var ans JudgeAnswer
		if outcome == llm.OutcomeOK {
			var ok bool
			if ans, ok = ParseSecurityJudge(content); !ok {
				call.Outcome, call.Err = llm.OutcomeUnparseable, nil
			}
		}
		run.Calls = append(run.Calls, call)
		if call.Outcome != llm.OutcomeOK {
			return run
		}

		idx := IndexFiles(chunkFiles(shown))
		var asking, silent []Candidate
		for _, j := range CheckVerdicts(open, ans.Verdicts, idx) {
			switch {
			case j.Judged:
				run.Judged[pos[j.Candidate.ID]] = j
			case slices.ContainsFunc(ans.Needs, func(n JudgeNeed) bool { return n.ID == j.Candidate.ID }):
				asking = append(asking, j.Candidate)
			default:
				silent = append(silent, j.Candidate)
			}
		}
		lower(silent)
		if len(asking) == 0 {
			return run
		}
		if round == MaxJudgeRounds {
			lower(asking)
			return run
		}
		wants = nil
		for _, c := range asking {
			i := slices.IndexFunc(ans.Needs, func(n JudgeNeed) bool { return n.ID == c.ID })
			for _, p := range nb.resolve(ans.Needs[i].Names, c.Finding.File) {
				wants = append(wants, want{path: p, owner: c.ID})
			}
		}
		n := nb.add(ctx, wants, asking)
		if nb.err != nil {
			run.Err = nb.err
			return run
		}
		if n == 0 {
			lower(asking)
			return run
		}
		open = asking
	}
}

// candidateFiles is what round 1 shows of the candidates' own files, in
// paths order: whole when all of them take at most half the budget, else
// windows of judgeContext lines around the candidates' spans; and what it
// costs.
func candidateFiles(paths []string, contents map[string]string, in []Candidate, budget int, cost chunk.Cost, count func(string) int) ([]ShownFile, int) {
	var whole []ShownFile
	total := 0
	for _, p := range paths {
		if text, ok := contents[p]; ok && text != "" {
			f := ShownFile{File: chunk.File{Path: p, Content: text, StartLine: 1}}
			whole = append(whole, f)
			total += shownCost(f, cost, count)
		}
	}
	if total <= budget/2 {
		return whole, total
	}
	var out []ShownFile
	total = 0
	for _, p := range paths {
		var spans [][2]int
		for _, c := range in {
			if c.Finding.File == p {
				spans = append(spans, [2]int{c.Finding.Line, c.Finding.EndLine})
			}
		}
		for _, w := range judgeWindows(p, contents[p], spans, judgeContext) {
			f := ShownFile{File: w}
			out = append(out, f)
			total += shownCost(f, cost, count)
		}
	}
	return out, total
}

// shownPaths is the distinct paths of the shown files, in order.
func shownPaths(shown []ShownFile) []string {
	var out []string
	for _, f := range shown {
		if !slices.Contains(out, f.Path) {
			out = append(out, f.Path)
		}
	}
	return out
}

// want is a file a candidate's related or needed names resolved to.
type want struct {
	path  string
	owner int
}

// neighbour is a shown file that is not a candidate's own.
type neighbour struct {
	file   ShownFile
	cost   int
	owners []int
	// rank is the order it was added in: a later one resolved from a later
	// candidate or name, or in a later round.
	rank int
}

// neighbours are the shown neighbour files of one judge run, within room
// tokens, each at most perFile. tried holds every path shown (evicted ones
// included) or unreadable in this run: never shown twice, nor read again. A
// file passed over for lack of room stays wanted: a later round that asks
// for it again may evict for it.
type neighbours struct {
	deps    JudgeDeps
	cost    chunk.Cost
	room    int
	perFile int
	list    []neighbour
	used    int
	added   int
	tried   map[string]bool
	// err is a broken source met by add: the run cannot go on.
	err error
}

// resolve is the scanned files names resolve to from a candidate's file.
func (nb *neighbours) resolve(names []string, from string) []string {
	if nb.deps.Plan == nil || len(names) == 0 {
		return nil
	}
	return nb.deps.Plan.Resolve(names, from)
}

// add shows the wanted files in order, each whole or cut to its first lines
// within perFile, and returns how many it added; files.MaxResolved at most.
// A want for a neighbour already shown only adds its owner; one for a path
// tried before (a candidate's own file, a neighbour dropped) is passed over.
// When a file does not fit, the neighbours of earlier rounds least wanted by
// open (fewest open owners, then the latest added, then by path) make room
// for it; this call's own files are never evicted. What still does not fit
// is cut to the room left, or passed over when not one line fits.
func (nb *neighbours) add(ctx context.Context, wants []want, open []Candidate) int {
	earlier := len(nb.list)
	added := 0
	for _, w := range wants {
		if i := slices.IndexFunc(nb.list, func(n neighbour) bool { return n.file.Path == w.path }); i >= 0 {
			if n := &nb.list[i]; !slices.Contains(n.owners, w.owner) {
				n.owners = append(n.owners, w.owner)
			}
			continue
		}
		if nb.tried[w.path] || added == files.MaxResolved {
			continue
		}
		text, err := nb.deps.Read(ctx, w.path)
		if errors.Is(err, gitrepo.ErrReaderBroken) {
			nb.err = fmt.Errorf("judge: %w", err)
			return added
		}
		if err != nil {
			nb.tried[w.path] = true
			continue
		}
		lines := splitLines(text)
		f, t, ok := fitHead(w.path, lines, len(lines), min(nb.perFile, nb.room), nb.cost, nb.deps.Count)
		if !ok {
			continue
		}
		for nb.used+t > nb.room && earlier > 0 {
			nb.evict(earlier, open)
			earlier--
		}
		if nb.used+t > nb.room {
			if f, t, ok = fitHead(w.path, lines, len(lines), nb.room-nb.used, nb.cost, nb.deps.Count); !ok {
				continue
			}
		}
		nb.tried[w.path] = true
		nb.list = append(nb.list, neighbour{file: f, cost: t, owners: []int{w.owner}, rank: nb.added})
		nb.used += t
		nb.added++
		added++
	}
	return added
}

// evict drops the neighbour among the first n least wanted by open.
func (nb *neighbours) evict(n int, open []Candidate) {
	wanted := func(x neighbour) int {
		k := 0
		for _, o := range open {
			if slices.Contains(x.owners, o.ID) {
				k++
			}
		}
		return k
	}
	worst := 0
	for i := 1; i < n; i++ {
		a, b := nb.list[i], nb.list[worst]
		if cmp.Or(cmp.Compare(wanted(a), wanted(b)), cmp.Compare(b.rank, a.rank), cmp.Compare(a.file.Path, b.file.Path)) < 0 {
			worst = i
		}
	}
	nb.used -= nb.list[worst].cost
	nb.list = slices.Delete(nb.list, worst, worst+1)
}

// files is the shown neighbours, in the order they were added.
func (nb *neighbours) files() []ShownFile {
	out := make([]ShownFile, len(nb.list))
	for i, n := range nb.list {
		out[i] = n.file
	}
	return out
}
