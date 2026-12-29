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
	Profile string
	// Notes are the repository's team notes, the same every round.
	Notes      Notes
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
// NotShown are the candidates round 1 left out, in input order: their file
// was beyond maxJudgeFiles or unreadable, they did not fit the budget beside
// the candidates before them, or their own lines alone do not fit it. A run
// shows every candidate that fits alone, or at least one of them, so pass
// NotShown to the next Judge call and repeat; once a run's NotShown is all
// of its input, it made no call and the rest fit no call at this budget:
// leave them unjudged.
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
// its first lines, within the budget. A candidate whose file is beyond the
// cap or unreadable is NotShown and never asked about. When the candidates'
// own windows exceed the budget, a candidate too large alone is shown with
// less context, down to its line and evidence lines; one that does not fit
// even so is NotShown. Then the last file's last candidate is left out
// (NotShown) until the rest fit.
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
	own := newOwnFiles(contents, req.Budget, cost, deps.Count)
	in, around := own.fit(paths, in)
	live := livePaths(paths, in)
	base, baseCost := own.show(live, in, around)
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
	// Only the files shown as a candidate's own: one whose candidates were
	// left out may still be a neighbour.
	for _, p := range live {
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
		prompt := RenderSecurityJudgePrompt(tpl, req.Profile, req.Notes, req.Ecosystems, open, shown)
		content, c, outcome, err := deps.Asker.Ask(ctx, SystemMessage, prompt, JudgeSchema(req.Notes))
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
		for _, j := range CheckVerdicts(open, ans.Verdicts, idx, req.Notes) {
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

// floorContext is a candidate shown at its smallest: its line and its
// evidence lines, no context, no span.
const floorContext = -1

// fit is the candidates round 1 can show of in within budget, in
// input order, and the context lines each is shown with where it is not
// judgeContext. A candidate whose own windows alone exceed the budget gets
// the most context that fits half of it, so it leaves room for the others;
// failing that its floor (floorContext) within the whole budget; one that
// does not fit even so is left out. Then, while the rest exceed the budget
// together, the last file's last candidate is left out. Every candidate kept
// fits alone, so one is always left when any fits: a run never makes no
// progress while a later one could.
func (o *ownFiles) fit(paths []string, in []Candidate) ([]Candidate, map[int]int) {
	budget := o.budget
	around := map[int]int{}
	solo := func(c Candidate, k, limit int) bool {
		_, t := o.show([]string{c.Finding.File}, []Candidate{c}, map[int]int{c.ID: k})
		return t <= limit
	}
	var fit []Candidate
	for _, c := range in {
		switch {
		case solo(c, judgeContext, budget):
		case solo(c, 0, budget/2):
			// The most context that fits: cost grows with it.
			lo, hi := 0, judgeContext
			for lo < hi {
				if mid := (lo + hi + 1) / 2; solo(c, mid, budget/2) {
					lo = mid
				} else {
					hi = mid - 1
				}
			}
			around[c.ID] = lo
		case solo(c, floorContext, budget):
			around[c.ID] = floorContext
		default:
			continue
		}
		fit = append(fit, c)
	}
	for len(fit) > 1 {
		live := livePaths(paths, fit)
		if _, t := o.show(live, fit, around); t <= budget {
			break
		}
		last := live[len(live)-1]
		for i := len(fit) - 1; i >= 0; i-- {
			if fit[i].Finding.File == last {
				fit = slices.Delete(fit, i, i+1)
				break
			}
		}
	}
	return fit, around
}

// livePaths is paths without the ones no candidate of in sits in.
func livePaths(paths []string, in []Candidate) []string {
	var out []string
	for _, p := range paths {
		if slices.ContainsFunc(in, func(c Candidate) bool { return c.Finding.File == p }) {
			out = append(out, p)
		}
	}
	return out
}

// ownFiles are the candidates' own files of one judge run, as read.
type ownFiles struct {
	contents map[string]string
	// whole is each file's cost shown whole, counted once: fit asks for it
	// over and over.
	whole  map[string]int
	lines  map[string][]string
	budget int
	cost   chunk.Cost
	count  func(string) int
}

func newOwnFiles(contents map[string]string, budget int, cost chunk.Cost, count func(string) int) *ownFiles {
	o := &ownFiles{contents: contents, whole: map[string]int{}, lines: map[string][]string{}, budget: budget, cost: cost, count: count}
	for p, text := range contents {
		o.lines[p] = splitLines(text)
		if text != "" {
			o.whole[p] = cost.File(p, text)
		}
	}
	return o
}

// show is what round 1 shows of the candidates' own files, in paths order:
// whole when all of them take at most half the budget, else windows around
// the candidates' spans, judgeContext lines each side unless around says
// otherwise (candidateSpans); and what it costs.
func (o *ownFiles) show(paths []string, in []Candidate, around map[int]int) ([]ShownFile, int) {
	var whole []ShownFile
	total := 0
	for _, p := range paths {
		if t, ok := o.whole[p]; ok {
			whole = append(whole, ShownFile{File: chunk.File{Path: p, Content: o.contents[p], StartLine: 1}})
			total += t
		}
	}
	if total <= o.budget/2 {
		return whole, total
	}
	var out []ShownFile
	total = 0
	for _, p := range paths {
		lines := o.lines[p]
		var spans []judgeSpan
		for _, c := range in {
			if c.Finding.File == p {
				k, ok := around[c.ID]
				if !ok {
					k = judgeContext
				}
				spans = append(spans, candidateSpans(c.Finding, lines, k)...)
			}
		}
		for _, w := range spanWindows(p, lines, spans) {
			f := ShownFile{File: w}
			out = append(out, f)
			total += shownCost(f, o.cost, o.count)
		}
	}
	return out, total
}

// candidateSpans is what a candidate shows of its file's lines with k
// context lines: its span. Below judgeContext its evidence lines too, so a
// shrunk window still holds what it quotes; at floorContext only its line
// and those.
func candidateSpans(f Finding, lines []string, k int) []judgeSpan {
	end, n := f.EndLine, k
	if k == floorContext {
		end, n = f.Line, 0
	}
	spans := []judgeSpan{{line: f.Line, end: end, n: n}}
	if k < judgeContext {
		for _, at := range evidenceLines(f, lines) {
			spans = append(spans, judgeSpan{line: at, end: at, n: n})
		}
	}
	return spans
}

// evidenceLines is, per non-blank evidence line, the line of lines it
// hashes like that is nearest f.Line, the lower on a tie; none for one that
// is nowhere.
func evidenceLines(f Finding, lines []string) []int {
	var hashes []uint64
	for _, e := range f.Evidence {
		if normalize(e) != "" {
			hashes = append(hashes, hashLine(e))
		}
	}
	if len(hashes) == 0 {
		return nil
	}
	best := make([]int, len(hashes))
	for i, l := range lines {
		h, n := hashLine(l), i+1
		for j, want := range hashes {
			if h == want && (best[j] == 0 || abs(n-f.Line) < abs(best[j]-f.Line)) {
				best[j] = n
			}
		}
	}
	return slices.DeleteFunc(best, func(n int) bool { return n == 0 })
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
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
