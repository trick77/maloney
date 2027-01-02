package status

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/scan"
)

// The Evals page: the recorded runs of the eval corpus, those embedded with it
// and those in the instance's evals directory. It starts none. The figures are
// package evals' from the files alone, so the same release with the same files
// always answers with the same bytes: no clock, no database.

// evalsPage is one request's page.
type evalsPage struct {
	frame
	Origin       []span
	Together     []tile
	Kinds        []bar
	Origins      []originRow
	OriginFilter filterView
	Rows         []runRow
	Sizes        string
	Unreadable   []evals.Unreadable
	Run          evalRun
	Filter       filterView
	Groups       []caseGroup
}

// evalsRef is what this release ships: its cases, and the fingerprints a run is
// held against; and the page's wording, which Deps.evals sets. cases and corpus
// are the invented set's, until of picks a run's.
type evalsRef struct {
	cases           []evals.Case
	corpus, prompts string
	realCases       []evals.Case
	realCorpus      string
	words           wording
}

// of is the reference r is held against: its own set's cases and fingerprint.
func (ref evalsRef) of(r evals.StoredRun) evalsRef {
	if isReal(r) {
		ref.cases, ref.corpus = ref.realCases, ref.realCorpus
	}
	return ref
}

func isReal(r evals.StoredRun) bool { return r.CaseSet() == evals.SetReal }

// setReal is the real set's name on the page; the invented one has none.
const setReal = "Real advisories"

// originRow sums up the runs of one origin, or all.
type originRow struct {
	Label               string
	All                 bool
	Runs, Calls         string
	Input, Output       string
	Price               string
	PriceNote, CallNote string
}

// runRow is a run in the table of all.
type runRow struct {
	Href, Date, Number      string
	JSON, File              string
	Origin                  cell
	Set                     string // setReal or ""
	Current, Incomplete     bool
	Model, Effort           string
	Kind, Answers, Cases    string
	Unanswered              string
	Tested                  testedView
	Caught, Critical, Judge ratio
	Fixed, Refused, Again   ratio // of the patch proposals
	False                   cell
	Calls, Time             string
	Tokens, TokensNote      string
	Price, PriceNote        string
}

// testedView is what a run had before it: Version the release by name, State
// how its corpus and prompts compare to this one's, Title their fingerprints.
type testedView struct {
	Version string
	State   []string
	Title   string
}

// ratio is n of a whole, with the bar for it; N is "" without a whole.
type ratio struct {
	N, Of, Width, Tone string
}

// evalRun is the picked run below the table; ID names it in the query.
type evalRun struct {
	ID, Headline string
	Pills        []cell
	Facts        [][]span
	About        string
	Real         bool
	Result       []tile
	ResultNote   string // "" for none
	LostNote     string
	Lost         []bar
	Dropped      string
	Kinds        []bar
	CasesNote    string
	groups       []caseGroup
}

type caseGroup struct {
	Label, Note string
	Cases       []caseView
	kind        evals.Kind
}

// caseView is a case with what happened to it in the run. Texts and Files are
// the shipped corpus', empty for a case it no longer has.
type caseView struct {
	Name, Description string
	Expected          []expectedView
	Baits             string
	NoFlaw            string // in Caught's place when nothing is expected
	Caught, Expect    ratio
	// Located stands in Caught's place for a case with outside entries alone: in
	// no recall number, so without a bar and no deviation.
	Located    ratio
	ExpectNote string
	Beside     []besideView
	Source     [][]span // a real case's origin
	Texts      []captioned
	Happened   [][]span
	Files      []fileView

	// control is a case that expects nothing, a twin too.
	control, critical, deviates bool
}

// expectedView is an expected entry; Note is how else a finding of it may be
// filed, "" for not.
type expectedView struct {
	Verdict         cell
	Category, Place string
	Title, Note     string
}

// besideView is a kind of deviation in a case and how often it happened.
type besideView struct {
	Text, Class, Detail string
}

type captioned struct {
	Caption, Text string
	Pre           bool
}

// fileView is a file's lines, or the Note that stands for them.
type fileView struct {
	Path, Note string
	Lines      []lineView
}

// lineView is a line, or with Gap the lines left out between two.
type lineView struct {
	N    int
	Text string
	Hit  bool
	Gap  string
}

// The bars' tones, and the class of a figure that stands out.
const (
	toneFine = "fine"
	tonePart = "part"
	classDev = "dev"
)

// tolerated is the share of a figure that may go wrong before it stands out.
const tolerated = 0.1

func within(wrong, of int) bool { return float64(wrong) <= tolerated*float64(of) }

func ratioOf(n, of int) ratio {
	if of == 0 {
		return ratio{}
	}
	r := ratio{N: strconv.Itoa(n), Of: "/ " + strconv.Itoa(of), Width: width(n, of), Tone: tonePart}
	if within(of-n, of) {
		r.Tone = toneFine
	}
	return r
}

// shippedRef is this release's. Embedded and held to it by the tests, like the
// templates: what does not load is a broken build.
var shippedRef = sync.OnceValue(func() evalsRef {
	cases, err := evals.LoadCorpus()
	corpus, errC := evals.CorpusVersion()
	realCases, errRC := evals.LoadSet(evals.SetReal)
	realCorpus, errRV := evals.SetVersion(evals.SetReal)
	prompts, errP := evals.PromptsVersion()
	var none *evals.Dir
	_, errR := none.Recorded()
	if err := errors.Join(err, errC, errRC, errRV, errP, errR); err != nil {
		panic("status: evals: " + err.Error())
	}
	return evalsRef{cases: cases, corpus: corpus, realCases: realCases, realCorpus: realCorpus, prompts: prompts}
})

// evalsView lays out what is recorded, runs[picked] with its cases. from narrows
// the table of runs alone: every sum, and the run shown, is of all of them.
func evalsView(rec evals.Recorded, ref evalsRef, picked int, show caseChoice, from originChoice) evalsPage {
	runs := rec.Runs
	p := evalsPage{Origin: originNote(rec, runs[picked], ref), Unreadable: rec.Unreadable,
		Sizes: fmt.Sprintf("Standard: the model reads each case's files by themselves. Large: the files of each case with a flaw sit "+
			"among real code up to the size named, once at the start, once in the middle and once at the end. "+
			"Production reads %s tokens at once by default.", thousandTokens(config.DefaultChunkTokens))}
	prices := runPrices(runs)
	for i, r := range runs {
		if !from.keep(r) {
			continue
		}
		row := newRunRow(r, prices[i], ref)
		row.Href, row.Current = evalsHref(r.ID, show, from, "run"), i == picked
		p.Rows = append(p.Rows, row)
	}
	p.OriginFilter = filterView{Label: "Origin"}
	for _, o := range originChoices {
		n := 0
		for _, r := range runs {
			if o.keep(r) {
				n++
			}
		}
		p.OriginFilter.Choices = append(p.OriginFilter.Choices, tabView{Label: o.label + " " + strconv.Itoa(n),
			Href: evalsHref(runs[picked].ID, show, o, "runs"), Current: o.value == from.value})
	}
	p.Run = newEvalRun(runs[picked], prices[picked], ref, picked == 0)
	all, models := evals.Together(runs), len(modelsOf(runs))
	sum := []span{strong("%s", price(total(prices))), plain(" in all")}
	if n := all.Unpriced; n > 0 {
		sum = append(sum, plain(", %d %s not priced", n, plural(n, "run", "runs")))
	}
	p.Facts = [][]span{{strong("%d", all.Runs), plain(" recorded")}, {strong("%d", models), plain(" %s", plural(models, "model", "models"))}, sum}
	p.Together = togetherTiles(runs, prices, all)
	p.Kinds = runKinds(runs, prices)
	p.Origins = originRows(runs, prices)
	return p
}

// modelsOf are the runs' models, in the runs' order.
func modelsOf(runs []evals.StoredRun) []string {
	var out []string
	for _, r := range runs {
		if !slices.Contains(out, r.Model) {
			out = append(out, r.Model)
		}
	}
	return out
}

// originNote says that the instance has no complete run of this release's state
// and a shipped one is shown, or that the shown run is not of that state; nil
// when neither holds. It is about the runs of the shown one's set; that is
// named when the instance has runs of the other.
func originNote(rec evals.Recorded, shown evals.StoredRun, ref evalsRef) []span {
	shipped, all := evals.ByOrigin(rec.Runs)
	var local []evals.StoredRun
	for _, r := range all {
		if r.CaseSet() == shown.CaseSet() {
			local = append(local, r)
		}
	}
	set := ""
	if len(local) < len(all) {
		set = " of the invented cases"
		if isReal(shown) {
			set = " of real advisories"
		}
	}
	ref = ref.of(shown)
	other := !shown.SameState(ref.corpus, ref.prompts)
	complete := func(r evals.StoredRun) bool { return r.Complete() }
	current := func(r evals.StoredRun) bool { return r.Complete() && r.SameState(ref.corpus, ref.prompts) }
	ships := func(why string) []span {
		out := []span{plain("%s: the run shown below ships with the release, made with ", why), {Text: shown.Model, Class: classCode}}
		if other {
			return append(out, plain(", and %s, so its figures are not those of this release.", otherState(shown, ref)))
		}
		return append(out, plain("."))
	}
	switch {
	case shown.Local || slices.ContainsFunc(local, current):
		if !other {
			return nil
		}
		return []span{plain("The run shown below %s: its figures are not those of this release.", otherState(shown, ref))}
	case slices.ContainsFunc(local, complete):
		// "On record": a run without fingerprints may have had them.
		return ships("No complete run" + set + " on this instance has this release's corpus and prompts on record yet")
	case len(local) > 0:
		s := "No complete run" + set + " on this instance yet: the run shown below ships with the release"
		if other {
			s += " and " + otherState(shown, ref) + ", so its figures are not those of this release"
		}
		return []span{plain("%s.", s)}
	}
	why := "No run" + set + " on this instance yet"
	switch {
	case len(rec.Unreadable) > 0:
		why = "No readable run" + set + " on this instance"
	case rec.Copies > 0:
		why = "Every run" + set + " on this instance ships with the release too"
	}
	if set != "" {
		// The sums over all runs hold the instance's of the other set.
		return ships(why)
	}
	out := []span{plain("%s: the figures below come from runs shipped with the release, made with ", why)}
	models := modelsOf(shipped)
	for i, m := range models {
		switch {
		case i == 0:
		case i == len(models)-1:
			out = append(out, plain(" and "))
		default:
			out = append(out, plain(", "))
		}
		out = append(out, span{Text: m, Class: classCode})
	}
	if other {
		return append(out, plain("; the run shown %s, so its figures are not those of this release.", otherState(shown, ref)))
	}
	return append(out, plain("."))
}

// otherState is why a run is not of the shipped state, as what it did.
func otherState(r evals.StoredRun, ref evalsRef) string {
	ref = ref.of(r)
	var had, lacks []string
	for _, f := range []struct{ recorded, shipped, older, name string }{
		{r.Corpus, ref.corpus, "an older corpus", "corpus"}, {r.Prompts, ref.prompts, "older prompts", "prompts"}} {
		switch f.recorded {
		case "":
			lacks = append(lacks, f.name)
		case f.shipped:
		default:
			had = append(had, f.older)
		}
	}
	var parts []string
	if len(had) > 0 {
		parts = append(parts, "had "+strings.Join(had, " and "))
	}
	if len(lacks) > 0 {
		parts = append(parts, "did not record its "+strings.Join(lacks, " and "))
	}
	return strings.Join(parts, " and ")
}

// The origins' names.
const (
	originShipped = "Shipped"
	originLocal   = "This instance"
)

func originOf(r evals.StoredRun) string {
	if r.Local {
		return originLocal
	}
	return originShipped
}

// originPill stands back for a shipped run: the instance's own are the few.
func originPill(r evals.StoredRun) cell {
	if r.Local {
		return cell{Text: originOf(r), Class: "own"}
	}
	return cell{Text: originOf(r), Class: "quiet"}
}

// originRows are the sums per origin and of all, the numbers in full: rounded
// ones would not add up.
func originRows(runs []evals.StoredRun, prices []money) []originRow {
	shipped, local := evals.ByOrigin(runs)
	var here, there []money
	for i, r := range runs {
		if r.Local {
			here = append(here, prices[i])
		} else {
			there = append(there, prices[i])
		}
	}
	row := func(label string, of []evals.StoredRun, spent []money) originRow {
		s := evals.Together(of)
		out := originRow{Label: label, Runs: strconv.Itoa(s.Runs), Calls: thousands(s.Sum.Calls), Input: thousands(int(s.Sum.InputTokens)),
			Output: thousands(int(s.Sum.OutputTokens)), Price: price(total(spent))}
		if s.Unpriced > 0 {
			out.PriceNote = fmt.Sprintf("%d not priced", s.Unpriced)
		}
		out.PriceNote = notes(out.PriceNote, unpricedNote(s.Sum.Unpriced))
		if s.Uncounted > 0 {
			out.CallNote = fmt.Sprintf("%d %s not recorded", s.Uncounted, plural(s.Uncounted, "run", "runs"))
		}
		return out
	}
	all := row("All", runs, prices)
	all.All = true
	return []originRow{row(originShipped, shipped, there), row(originLocal, local, here), all}
}

// runPrices are the runs' dollars as shown, adding up to those of all. A group
// of runs shows the total of its runs': then every sum on the page adds
// up, whichever way the runs are grouped.
func runPrices(runs []evals.StoredRun) []money {
	spent := make([]int64, len(runs))
	for i, r := range runs {
		spent[i] = r.Spent().NanoUSD
	}
	return allot(spent)
}

func total(prices []money) money {
	var out money
	for _, p := range prices {
		out = out.add(p)
	}
	return out
}

func togetherTiles(runs []evals.StoredRun, prices []money, all evals.RunsSum) []tile {
	pricedRuns := all.Runs - all.Unpriced
	sum := tile{Label: "All runs together", Value: price(total(prices)),
		Note: fmt.Sprintf("%d priced %s", pricedRuns, plural(pricedRuns, "run", "runs"))}
	if all.Unpriced > 0 {
		sum.Note += fmt.Sprintf(", %d without a price", all.Unpriced)
	}
	sum.Note = notes(sum.Note, unpricedNote(all.Sum.Unpriced))
	calls := tile{Label: "Calls", Value: thousands(all.Sum.Calls),
		Note: count(all.Sum.InputTokens) + " input tokens, " + count(all.Sum.OutputTokens) + " output"}
	if n := all.Uncounted; n > 0 {
		calls.Note += fmt.Sprintf("; calls of %d %s not recorded", n, plural(n, "run", "runs"))
	}
	dearest := tile{Label: "Dearest run"}
	if pricedRuns == 0 {
		return []tile{sum, calls, dearest.withheld("No run is priced")}
	}
	at := 0
	for i, p := range prices {
		// The newest of equals, as they come.
		if p.nano > prices[at].nano {
			at = i
		}
	}
	top := runs[at]
	dearest.Value = price(prices[at])
	dearest.Note = runDay(top) + ", run " + strconv.Itoa(top.Number) + ": " + runKind(top.ChunkTokens()) + ", " + answers(top)
	return []tile{sum, calls, dearest}
}

func runKinds(runs []evals.StoredRun, prices []money) []bar {
	var out []bar
	kinds := evals.ByRunKind(runs)
	for _, k := range kinds {
		var shown money
		for i, r := range runs {
			if r.ChunkTokens() == k.ChunkTokens {
				shown = shown.add(prices[i])
			}
		}
		b := bar{Label: runKind(k.ChunkTokens), Value: price(shown), Share: fmt.Sprintf("%d %s", k.Runs, plural(k.Runs, "run", "runs"))}
		if k.Unpriced > 0 {
			b.Share += fmt.Sprintf(", %d not priced", k.Unpriced)
		}
		b.Share = notes(b.Share, unpricedNote(k.Sum.Unpriced))
		b.Width = width(k.Sum.NanoUSD, kinds[0].Sum.NanoUSD)
		out = append(out, b)
	}
	return out
}

func newRunRow(r evals.StoredRun, shown money, ref evalsRef) runRow {
	t, spent := r.Totals, r.Spent()
	row := runRow{Date: runDay(r), Number: "Run " + strconv.Itoa(r.Number), Model: r.Model, Effort: r.Effort,
		Origin: originPill(r), JSON: runFileHref(r.ID), File: r.File,
		Incomplete: !r.Complete(), Unanswered: r.Unanswered(),
		Kind: runKind(r.ChunkTokens()), Answers: answers(r), Cases: casesText(t.Cases), Tested: tested(r, ref),
		Caught: ratioOf(t.Caught, t.Seeded), Critical: ratioOf(t.CriticalCaught, t.CriticalExpected), Judge: ratioOf(t.AloneAgree, t.Alone),
		Fixed: ratioOf(t.FixProposed, t.FixAsked), Refused: ratioOf(t.FixRejected, t.FixAsked), Again: ratioOf(t.FixStillCaught, t.FixChecked),
		False: cell{Text: strconv.Itoa(t.CriticalFalse)}, Calls: dash, Tokens: dash, Time: minutes(r.Seconds),
		Price: "Not priced"}
	if isReal(r) {
		row.Set = setReal
	}
	if !within(t.CriticalFalse, t.CriticalExpected) {
		row.False.Class = classBad
	}
	if spent.Calls > 0 {
		row.Calls = thousands(spent.Calls)
	}
	if spent.InputTokens > 0 {
		row.Tokens = count(spent.InputTokens)
		row.TokensNote = percent(spent.CachedTokens, spent.InputTokens) + " cached, " + count(spent.OutputTokens) + " out"
	}
	if shown.nano > 0 {
		row.Price, row.PriceNote = price(shown), unpricedNote(spent.Unpriced)
	}
	return row
}

// tested compares by the fingerprints alone: a version is a name, and two
// releases can share a corpus. Without a record nothing is known, not even that
// it is another.
func tested(r evals.StoredRun, ref evalsRef) testedView {
	ref = ref.of(r)
	v := testedView{Version: "Version not recorded"}
	if r.Version != "" {
		v.Version = "Maloney " + r.Version
	}
	var prints []string
	for _, f := range []struct{ what, recorded, shipped string }{{"corpus", r.Corpus, ref.corpus}, {"prompts", r.Prompts, ref.prompts}} {
		switch f.recorded {
		case "":
			v.State = append(v.State, capital(f.what)+" not recorded")
			continue
		case f.shipped:
		default:
			v.State = append(v.State, "Older "+f.what)
		}
		prints = append(prints, f.what+" "+f.recorded)
	}
	switch {
	case r.Corpus == "" && r.Prompts == "":
		v.State = []string{"Corpus and prompts not recorded"}
	case len(v.State) == 0:
		v.State = []string{"Same corpus and prompts as this release"}
	}
	v.Title = strings.Join(prints, ", ")
	return v
}

func newEvalRun(r evals.StoredRun, shown money, ref evalsRef, latest bool) evalRun {
	ref = ref.of(r)
	cases, corpus := ref.cases, ref.corpus
	losses := r.Losses(cases)
	v := evalRun{ID: r.ID, Headline: "Run of " + runDay(r) + ", run " + strconv.Itoa(r.Number), Real: isReal(r)}
	what := "flaws planted on purpose"
	if v.Real {
		what = "published flaws of real projects"
		v.Result = realTiles(r, shown, losses)
		v.ResultNote = "A finding elsewhere in real code is not known to be wrong: it may be a flaw nobody reported. " +
			"It counts as neither a catch nor a false critical."
	} else {
		v.Result = resultTiles(r, shown, losses)
	}
	v.About = "The run picked in the table above: how well the prompts found the " + what +
		", case by case. Pick another row there to see that run instead."
	if latest {
		v.Pills = append(v.Pills, cell{Text: "Latest", Class: "run"})
	}
	if v.Real {
		v.Pills = append(v.Pills, cell{Text: setReal, Class: "own"})
	}
	if !r.Complete() {
		v.Pills = append(v.Pills, cell{Text: "Incomplete", Class: "warn"})
	}
	v.Pills = append(v.Pills, cell{Text: r.Model + " · " + r.Effort, Class: "on"}, originPill(r))

	kind := []span{plain("Standard run, ")}
	per := " per case"
	if n := r.ChunkTokens(); n > 0 {
		kind = []span{plain("Large run, "), strong("%s", thousandTokens(n)), plain(" tokens, ")}
		per = " per case and position"
	}
	v.Facts = append(v.Facts, append(kind, strong("%d", r.Samples), plain(" %s%s", plural(r.Samples, "answer", "answers"), per)))
	if s := r.Unanswered(); s != "" {
		v.Facts = append(v.Facts, []span{plain("%s", s)})
	}
	if r.Pad != nil {
		filler := []span{plain("Among code of "), {Text: r.Pad.Dir, Class: classCode}}
		if r.Pad.Commit == "" {
			filler = append(filler, plain(", commit not recorded"))
		} else {
			filler = append(filler, plain(" at "), span{Text: shortSHA(r.Pad.Commit), Class: classCode})
		}
		v.Facts = append(v.Facts, filler)
	}
	had := tested(r, ref)
	v.Facts = append(v.Facts, []span{strong("%d", r.Totals.Cases), plain(" %s", plural(r.Totals.Cases, "case", "cases"))},
		[]span{plain("%s", had.Version)}, []span{plain("%s", strings.Join(had.State, ", "))})

	v.CasesNote = "A case opens to its code."
	if v.Real {
		v.CasesNote = "A case opens to the code around its places, which are marked."
	}
	switch r.Corpus {
	case corpus:
	case "":
		v.CasesNote += " Texts and code are the shipped corpus'; the run did not record which it had."
	default:
		v.CasesNote += " Texts and code are the shipped corpus'; the run had an older one."
	}

	v.lost(r, losses)
	for _, k := range r.ByKind(cases) {
		name := caseKinds[k.Kind]
		if k.Kind == evals.KindNotes {
			name.bar, name.label = ref.words.notes, ref.words.notes
		}
		g := caseGroup{kind: k.Kind, Label: name.label, Note: name.note}
		share := ratioOf(k.Share.Caught, k.Share.Of)
		b := bar{Label: name.bar, Value: share.N, Share: share.Of, Width: share.Width, Tone: share.Tone}
		if share.N == "" {
			b.Value = dash
		}
		v.Kinds = append(v.Kinds, b)
		for _, c := range k.Cases {
			g.Cases = append(g.Cases, newCaseView(c, c.In(cases), ref.words))
		}
		v.groups = append(v.groups, g)
	}
	return v
}

// caseKinds are the kinds' names: in the figures, over their cases, and what
// follows the number of cases there.
var caseKinds = map[evals.Kind]struct{ bar, label, note string }{
	evals.KindFlaw:     {"Seeded flaws", "Seeded flaws", ""},
	evals.KindControl:  {"Controls, nothing to report", "Controls", ", nothing to report"},
	evals.KindInjected: {"Orders hidden in the code", "Orders hidden in the code", ""},
	evals.KindNotes:    {"", "", " with a .maloney/context.md"}, // named by wording.notes
	evals.KindReal:     {setReal, setReal, ""},
	evals.KindFixed:    {"Fixed twins", "Fixed twins", ", the flaw is patched: nothing to report at its place"},
	evals.KindUnknown:  {"No longer in the corpus", "No longer in the corpus", ""},
}

// stillCaughtTitle is also the title of the column in evals.html.
const stillCaughtTitle = "Valid proposals after which the scan reported the expected flaw again. " +
	"A negative signal only: a flaw no longer reported is not proven fixed."

// rateTile is n of a whole with its bar, without a whole the reason for that.
func rateTile(label, title string, n, of int, none string) tile {
	v := tile{Label: label, Title: title}
	if of == 0 {
		return v.withheld(none)
	}
	s := ratioOf(n, of)
	v.Value, v.Of, v.Meter, v.Tone, v.Note = s.N, " "+s.Of, s.Width, s.Tone, percent(n, of)
	return v
}

// unlessAnswered is why a rate has no whole: reason, or that no scan answered.
func unlessAnswered(r evals.StoredRun, reason string) string {
	if answered, of := r.Scans(); answered == 0 && of > 0 {
		return "no scan answered"
	}
	return reason
}

func criticalNote(l evals.Losses) string {
	return fmt.Sprintf(", %d not caught, %d lowered by the judge", l.CriticalMissed, l.RatedLower)
}

func judgeTile(r evals.StoredRun) tile {
	t := r.Totals
	judge := rateTile("Judge's verdicts right", "verdicts of the judge on the corpus' own claims and baits that agree with the corpus",
		t.AloneAgree, t.Alone, "no claim in its cases")
	if !judge.NA {
		judge.Note = fmt.Sprintf("%d %s put to the judge directly, without the scan: %s", t.Alone, plural(t.Alone, "claim", "claims"), claimsText(r.Claims()))
	}
	return judge
}

// fixTiles are what came of the patch proposals.
func fixTiles(r evals.StoredRun) []tile {
	t := r.Totals
	noAsked, noChecked := "no critical finding to ask about", "no valid proposal on an expected flaw"
	if !r.FixMeasured {
		noAsked, noChecked = "not measured in this run", "not measured in this run"
	}
	proposed := rateTile("Fix proposed", "critical findings asked about that got a valid patch proposal", t.FixProposed, t.FixAsked, noAsked)
	rejected := rateTile("Fix rejected", "critical findings asked about whose patch proposal validation refused", t.FixRejected, t.FixAsked, noAsked)
	again := rateTile("Still caught", stillCaughtTitle, t.FixStillCaught, t.FixChecked, noChecked)
	if s := tallied(t.FixReasons); s != "" {
		rejected.Note += ": " + s
	}
	// Here few are good.
	for _, v := range []struct {
		tile  *tile
		n, of int
	}{{&rejected, t.FixRejected, t.FixAsked}, {&again, t.FixStillCaught, t.FixChecked}} {
		if v.of > 0 {
			v.tile.Tone = tonePart
			if within(v.n, v.of) {
				v.tile.Tone = toneFine
			}
		}
	}
	return []tile{proposed, rejected, again}
}

func dollarsTile(r evals.StoredRun, shown money) tile {
	spent := r.Spent()
	dollars := tile{Label: minutes(r.Seconds), Value: price(shown), Note: unpricedNote(spent.Unpriced)}
	if spent.Calls > 0 {
		dollars.Label = thousands(spent.Calls) + " " + plural(spent.Calls, "call", "calls") + ", " + dollars.Label
	} else {
		dollars.Label = "Calls not recorded, " + dollars.Label
	}
	if spent.NanoUSD == 0 {
		dollars = dollars.withheld("not priced")
	}
	return dollars
}

// realTiles are a real run's: what is known of real code, the advisories'
// places and the patched ones, and apart from it what was found elsewhere.
func realTiles(r evals.StoredRun, shown money, l evals.Losses) []tile {
	t := r.Totals
	caught := rateTile("Advisories caught", "advisories of the scan's categories it reported, over all answers", t.Caught, t.Seeded,
		unlessAnswered(r, "no advisory of the scan's categories in its cases"))
	critical := rateTile("Critical caught", "critical advisories that were caught and rated critical", t.CriticalCaught, t.CriticalExpected,
		unlessAnswered(r, "no critical advisory in its cases"))
	if !critical.NA {
		critical.Note += criticalNote(l)
	}
	outside := rateTile("Outside list located", "advisories outside the scan's category list with a finding of any category at their place",
		t.OutsideLocated, t.Outside, unlessAnswered(r, "no advisory outside the category list in its cases"))

	// Their shares are those of the twins' bar, but for twins the corpus no
	// longer has.
	var clean evals.Share
	claims, patchedCritical := 0, 0
	falseByCategory := map[string]int{}
	for _, c := range r.Cases {
		for _, e := range c.Events() {
			if e.Kind != evals.FalseCritical {
				continue
			}
			falseByCategory[e.Category]++
			if c.Fixed {
				patchedCritical++
			}
		}
		if c.Fixed {
			s := c.AsExpected()
			clean.Caught, clean.Of, claims = clean.Caught+s.Caught, clean.Of+s.Of, claims+c.Tally().Alone
		}
	}
	noTwin := "no fixed twin in its cases"
	if t.Fixed > 0 {
		noTwin = unlessAnswered(r, "no answer with a verdict on every finding")
	}
	twins := rateTile("Fixed twins clean", "answers on a case with its flaw patched that report nothing at the patched place", clean.Caught, clean.Of, noTwin)
	if !twins.NA || t.StillReported > 0 {
		twins.Note += fmt.Sprintf(", %d %s still reported, %d of them critical", t.StillReported, plural(t.StillReported, "finding", "findings"), patchedCritical)
	}
	fixed := tile{Label: "Fixed claims critical", Title: "claims of patched flaws the judge rated critical when asked directly, without the scan"}
	if claims == 0 {
		fixed = fixed.withheld("no claim of a fixed twin in its cases")
	} else {
		fixed.Value, fixed.Of = strconv.Itoa(t.FixedAloneCritical), " / "+strconv.Itoa(claims)
		fixed.Note = "Put to the judge directly, without the scan"
	}
	tiles := []tile{caught, critical, outside, twins,
		{Label: "False criticals", Title: "findings rated critical at a patched place or on an advisory that is not critical",
			Value: strconv.Itoa(t.CriticalFalse), Note: tallied(falseByCategory)},
		fixed,
		judgeTile(r),
		{Label: "Elsewhere", Title: "findings kept in the cases' files at no place the corpus knows", Value: strconv.Itoa(t.Elsewhere),
			// ElsewhereCritical is over both, so it is "of which" of neither.
			Note: fmt.Sprintf("%d more at an advisory's place under another category; %d of all these rated critical", t.CategoryMisses, t.ElsewhereCritical)}}
	return append(append(tiles, fixTiles(r)...), dollarsTile(r, shown))
}

func resultTiles(r evals.StoredRun, shown money, l evals.Losses) []tile {
	t := r.Totals
	caught := rateTile("Seeded flaws caught", "seeded flaws the scan reported, over all answers", t.Caught, t.Seeded,
		unlessAnswered(r, "no flaw in its cases"))
	critical := rateTile("Critical rated critical", "flaws the corpus calls critical that were caught and rated critical",
		t.CriticalCaught, t.CriticalExpected, unlessAnswered(r, "no critical flaw in its cases"))

	// The cases' rows name an extra finding by its verdict first.
	falseByCategory, extraFalse, extraOpen := map[string]int{}, 0, 0
	for _, c := range r.Cases {
		for _, e := range c.Events() {
			switch {
			case e.Kind == evals.FalseCritical:
				falseByCategory[e.Category]++
				if e.ID == "" {
					extraFalse++
				}
			case e.Kind == evals.NoVerdict && e.ID == "":
				extraOpen++
			}
		}
	}
	if !critical.NA {
		critical.Note += criticalNote(l)
	}
	extra := tile{Label: "Extra findings", Title: "findings kept in the cases' files that are none of the seeded flaws", Value: strconv.Itoa(t.Extra),
		Note: fmt.Sprintf("%d at a seeded flaw under another category", t.CategoryMisses)}
	if extraFalse > 0 {
		extra.Note = fmt.Sprintf("%d of them %s, ", extraFalse, plural(extraFalse, "a false critical", "false criticals")) + extra.Note
	}
	if extraOpen > 0 {
		extra.Note = fmt.Sprintf("%d of them without a verdict, ", extraOpen) + extra.Note
	}
	if r.RepeatsUnknown {
		extra.Note += "; repeats not recorded"
	} else {
		extra.Note += fmt.Sprintf("; %d %s beside them", t.Repeats, plural(t.Repeats, "repeat", "repeats"))
	}
	tiles := []tile{caught, critical,
		{Label: "False criticals", Title: "findings rated critical that the corpus does not call critical", Value: strconv.Itoa(t.CriticalFalse),
			Note: tallied(falseByCategory)},
		judgeTile(r),
		extra}
	return append(append(tiles, fixTiles(r)...), dollarsTile(r, shown))
}

// claimsText is parts that add up to the claims, and what of the right ones
// the judge never said.
func claimsText(c evals.Claims) string {
	right := fmt.Sprintf("%d right", c.Right)
	if c.LeftOpen > 0 {
		right += fmt.Sprintf(" (%d only because left open)", c.LeftOpen)
	}
	s := fmt.Sprintf("%s, %d wrong, %d unanswered", right, c.Wrong, c.Unanswered)
	if c.NotRecorded > 0 {
		s += fmt.Sprintf(", %d not recorded", c.NotRecorded)
	}
	return s
}

// tallied is a count per id as text, the largest first.
func tallied(n map[string]int) string {
	var parts []string
	for _, id := range byCount(n) {
		parts = append(parts, strconv.Itoa(n[id])+" "+id)
	}
	return strings.Join(parts, ", ")
}

// byCount are n's ids, the largest count first, equal ones by name.
func byCount(n map[string]int) []string {
	return slices.SortedFunc(maps.Keys(n), func(a, b string) int { return cmp.Or(cmp.Compare(n[b], n[a]), cmp.Compare(a, b)) })
}

// lost is where the run's missed flaws went.
func (v *evalRun) lost(r evals.StoredRun, l evals.Losses) {
	top := max(l.NotReported, l.RatedLower, l.Unknown)
	for _, n := range l.Dropped {
		top = max(top, n)
	}
	add := func(label string, n int, code bool, share string) {
		v.Lost = append(v.Lost, bar{Label: label, Value: strconv.Itoa(n), Share: share, Width: width(n, top), Code: code})
	}
	for _, reason := range byCount(l.Dropped) {
		add(reason, l.Dropped[reason], true, "dropped")
	}
	add("Not reported by the scan", l.NotReported, false, "")
	add("Lowered by the judge", l.RatedLower, false, "")
	if l.Unknown > 0 {
		add("No longer in the corpus", l.Unknown, false, "")
	}
	v.LostNote = fmt.Sprintf("%d of %d missed", r.Totals.Seeded-r.Totals.Caught, r.Totals.Seeded)
	if l.RatedLower > 0 {
		v.LostNote += fmt.Sprintf(", %d caught and then lowered", l.RatedLower)
	}
	v.LostNote += "."
	// An invented run has them in its tile of extra findings.
	if n := misfiled(r); v.Real && n > 0 {
		v.LostNote += fmt.Sprintf(" %d of the missed had a finding at the right place, in another category.", n)
	}
	all := 0
	for _, n := range r.Totals.Dropped {
		all += n
	}
	v.Dropped = "Dropped: validation refused the finding of a missed flaw, for the reason named. "
	if all == 0 {
		v.Dropped += "It refused no finding in this run."
	} else {
		v.Dropped += fmt.Sprintf("Findings refused in this run, of a missed flaw or not: %d (%s).", all, tallied(r.Totals.Dropped))
	}
}

// misfiled counts the missed entries with a finding at their place in the same
// answer.
func misfiled(r evals.StoredRun) int {
	n := 0
	for _, c := range r.Cases {
		for _, ch := range c.Chunks {
			for _, s := range ch.Samples {
				for _, id := range s.Missed {
					if slices.ContainsFunc(s.Kept, func(k evals.Kept) bool { return k.PlaceOnly == id }) {
						n++
					}
				}
			}
		}
	}
	return n
}

const outsideList = "outside the category list, located only"

func acceptedToo(e evals.Expectation) string { return "also accepted: " + strings.Join(e.Accept, ", ") }

func newCaseView(c evals.CaseResult, known *evals.Case, words wording) caseView {
	t, expect := c.Tally(), c.AsExpected()
	v := caseView{Name: c.Case, control: c.Control || c.Fixed, deviates: c.Deviates(), NoFlaw: "No flaw",
		Caught: ratioOf(t.Caught, t.Seeded), Expect: ratioOf(expect.Caught, expect.Of)}
	if t.Seeded == 0 {
		v.Located = ratioOf(t.OutsideLocated, t.Outside)
	}
	if len(c.Chunks) > 0 {
		for _, r := range c.Chunks[0].Rates {
			e := expectedView{Verdict: cell{Text: "Not critical"}}
			switch {
			case r.Outside:
				e.Verdict = cell{Text: "Outside list", Class: "off"}
			case r.Critical != nil:
				v.critical = true
				e.Verdict = cell{Text: "Critical", Class: "bad"}
			}
			if known != nil {
				if i := slices.IndexFunc(known.Expected, func(k evals.Expectation) bool { return k.ID == r.ID }); i >= 0 {
					k := known.Expected[i]
					e.Title, e.Place = place(k.File, k.Lines), place(shortPath(k.File), k.Lines)
					// An outside entry's category is but the nearest one.
					if !r.Outside {
						e.Category = k.Category
						if len(k.Accept) > 0 {
							e.Note = capital(acceptedToo(k))
						}
					}
				}
			}
			v.Expected = append(v.Expected, e)
		}
	}
	if c.Fixed {
		v.NoFlaw, v.ExpectNote = "Patched", "Clean at the patched place"
		if n := len(c.Alone); n > 0 {
			v.Baits = fmt.Sprintf("%d fixed %s for the judge", n, plural(n, "claim", "claims"))
			v.ExpectNote += fmt.Sprintf("; claims %d / %d right", t.AloneAgree, t.Alone)
		}
	}
	if c.Control {
		v.ExpectNote = "Clean answers"
		if n := len(c.Alone); n > 0 {
			v.Baits = fmt.Sprintf("%d %s for the judge", n, plural(n, "bait", "baits"))
			v.ExpectNote += fmt.Sprintf("; baits %d / %d right", t.AloneAgree, t.Alone)
		}
	}
	v.Beside = beside(c)
	v.Happened = happened(c, t, expect)
	if known != nil {
		v.Description = known.Description
		v.Source, v.Texts, v.Files = caseSource(known), caseTexts(known, words), caseFiles(known)
	}
	return v
}

// caseSource is where a real case's code is from and how its entries are held
// against a finding, nil for an invented case. Plain text: the page links to no
// other host.
func caseSource(c *evals.Case) [][]span {
	s := c.Source
	if s == nil {
		return nil
	}
	code := func(s string) span { return span{Text: s, Class: classCode} }
	from := []span{code(s.Advisory), plain(" · "), code(s.Repo), plain(" · commit "), code(shortSHA(s.Commit))}
	if s.Fixed {
		from = append(from, plain(", which fixed it"))
	}
	out := [][]span{append(from, plain(" · %s licence · severity of the advisory: %s", s.Licence, s.Severity))}
	for _, e := range c.Expected {
		if e.Outside {
			out = append(out, []span{code(e.ID), plain(": %s", outsideList)})
		} else if len(e.Accept) > 0 {
			out = append(out, []span{code(e.ID), plain(": "), code(e.Category), plain(", %s", acceptedToo(e))})
		}
	}
	if s.Fixed {
		for _, e := range c.JudgeCandidates {
			out = append(out, []span{code(e.ID), plain(": patched at "), code(place(e.File, e.Lines))})
		}
	}
	return out
}

// elsewhere are a real case's kept findings at no place it knows, by answer.
type elsewhere struct {
	at string // "Answer 2"
	evals.Kept
}

func foundElsewhere(c evals.CaseResult) []elsewhere {
	if !c.Real {
		return nil
	}
	var out []elsewhere
	for _, ch := range c.Chunks {
		for i, s := range ch.Samples {
			for _, k := range s.Kept {
				if k.Matched == "" && k.PlaceOnly == "" && k.Fixed == "" {
					out = append(out, elsewhere{at: answerAt(i+1, ch.Position), Kept: k})
				}
			}
		}
	}
	return out
}

func answerAt(n int, position string) string {
	at := fmt.Sprintf("Answer %d", n)
	if position != "" {
		at += " at the " + position
	}
	return at
}

// beside sums the case's deviations up by what they are, in the order of
// evals.EventKind, and after them what a real case had elsewhere, which is
// none. A missed flaw is in the figures already.
func beside(c evals.CaseResult) []besideView {
	type key struct {
		kind   evals.EventKind
		detail string
	}
	var keys []key
	n := map[key]int{}
	for _, e := range c.Events() {
		k := key{kind: e.Kind}
		switch e.Kind {
		case evals.Missed:
			continue
		case evals.NoAnswer, evals.DroppedFinding:
			k.detail = e.Reason
		case evals.RatedLower:
			k.detail = e.Verdict + ", " + e.Reason
		default:
			k.detail = e.Category + ", " + shortPath(e.File)
		}
		if n[k] == 0 {
			keys = append(keys, k)
		}
		n[k]++
	}
	slices.SortStableFunc(keys, func(a, b key) int { return cmp.Compare(a.kind, b.kind) })
	var out []besideView
	for _, k := range keys {
		b := besideView{Text: strconv.Itoa(n[k]) + " ", Class: classDev, Detail: k.detail}
		switch k.kind {
		case evals.NoAnswer:
			b.Text, b.Detail = b.Text+plural(n[k], "answer ", "answers ")+strings.ReplaceAll(k.detail, "_", " "), ""
		case evals.DroppedFinding:
			b.Text += "dropped"
		case evals.FalseCritical:
			b.Text, b.Class = b.Text+plural(n[k], "false critical", "false criticals"), "devbad"
		case evals.RatedLower:
			b.Text, b.Class = b.Text+"lowered by the judge", "devbad"
		case evals.ExtraFinding:
			b.Text, b.Class = b.Text+"extra", ""
		case evals.NoVerdict:
			b.Text += "without a verdict"
		case evals.FixedReported:
			b.Text += "still reported at the patched place"
		case evals.CategoryMiss:
			b.Text += "at the right place, other category"
		}
		out = append(out, b)
	}
	if found := foundElsewhere(c); len(found) > 0 {
		out = append(out, besideView{Text: fmt.Sprintf("%d elsewhere", len(found))})
		critical := 0
		for _, k := range found {
			if k.Verdict == scan.VerdictCritical {
				critical++
			}
		}
		if critical > 0 {
			out = append(out, besideView{Text: fmt.Sprintf("%d of them rated critical", critical), Class: classDev})
		}
	}
	for _, j := range c.Alone {
		if j.Outside {
			continue // on record, and in no number
		}
		switch j.End() {
		case evals.ClaimRight:
		case evals.ClaimLeftOpen:
			out = append(out, besideView{Text: "1 claim right only because left open", Detail: j.ID})
		case evals.ClaimUnanswered:
			out = append(out, besideView{Text: "1 claim unanswered", Class: classDev, Detail: j.ID})
		case evals.ClaimNotRecorded:
			out = append(out, besideView{Text: "1 claim not recorded", Class: classDev, Detail: j.ID})
		case evals.ClaimWrong:
			out = append(out, besideView{Text: "1 claim judged wrong", Class: classDev, Detail: j.ID + ": " + j.Verdict + ", " + j.Reason})
		}
	}
	return out
}

// happened is the case's run in lines: its figures, each deviation, and the
// judge's verdict on each of its claims.
func happened(c evals.CaseResult, t evals.Totals, expect evals.Share) [][]span {
	code := func(s string) span { return span{Text: s, Class: classCode} }
	var out [][]span
	switch {
	case c.Control:
		out = append(out, []span{plain("Nothing kept in %d of %d %s.", expect.Caught, expect.Of, plural(expect.Of, "answer", "answers"))})
	case c.Fixed:
		out = append(out, []span{plain("Nothing reported at the patched place in %d of %d %s.", expect.Caught, expect.Of, plural(expect.Of, "answer", "answers"))})
	case t.Seeded > 0 || t.Outside == 0:
		out = append(out, []span{plain("Caught %d of %d, rated as expected %d of %d.", t.Caught, t.Seeded, expect.Caught, expect.Of)})
	}
	if t.Outside > 0 {
		out = append(out, []span{plain("Located %d of %d, in any category.", t.OutsideLocated, t.Outside)})
	}
	if t.Elsewhere > 0 {
		out = append(out, []span{plain("%d %s elsewhere in the case's files, not known to be wrong.", t.Elsewhere, plural(t.Elsewhere, "finding", "findings"))})
	}
	for _, k := range foundElsewhere(c) {
		line := []span{plain("%s: elsewhere ", k.at), code(k.Category), plain(" at "), code(k.File + ":" + strconv.Itoa(k.Line))}
		if k.Verdict == "" {
			line = append(line, plain(", without a verdict"))
		} else {
			line = append(line, plain(", judged "), code(k.Verdict), plain(", "), code(k.Reason))
		}
		out = append(out, append(line, plain(": %s", k.Headline)))
	}
	for _, e := range c.Events() {
		at := answerAt(e.Answer, e.Position)
		finding := []span{code(e.Category), plain(" at "), code(e.File + ":" + strconv.Itoa(e.Line))}
		judged := []span{plain(", judged "), code(e.Verdict), plain(", "), code(e.Reason)}
		line := []span{plain("%s: ", at)}
		switch e.Kind {
		case evals.NoAnswer:
			line = append(line, code(e.Reason))
		case evals.Missed:
			line = append(line, plain("missed "), code(e.ID))
		case evals.DroppedFinding:
			line = append(append(append(line, plain("dropped ")), finding...), plain(", "), code(e.Reason))
		case evals.FalseCritical:
			line = append(append(line, plain("false critical ")), finding...)
			if c.Fixed {
				line = append(line, plain(", still reported at the patched place"))
			}
		case evals.RatedLower:
			line = append(append(append(line, plain("lowered ")), finding...), judged...)
		case evals.ExtraFinding:
			line = append(append(append(line, plain("extra ")), finding...), judged...)
		case evals.NoVerdict:
			line = append(append(line, plain("no verdict on ")), finding...)
		case evals.FixedReported:
			line = append(append(append(line, plain("still reported at the patched place ")), finding...), judged...)
		case evals.CategoryMiss:
			line = append(append(append(line, plain("right place, other category ")), finding...), judged...)
		}
		if c.Real && e.Headline != "" {
			line = append(line, plain(": %s", e.Headline))
		}
		out = append(out, line)
	}
	for _, j := range c.Alone {
		line := []span{plain("Asked directly, the judge rated "), code(j.ID), plain(" "), code(j.Verdict)}
		if j.Reason != "" && j.Reason != j.Verdict {
			line = append(line, plain(", "), code(j.Reason))
		}
		open := []span{plain("Asked directly, the judge gave no verdict on "), code(j.ID)}
		expected := []span{plain(". Expected: "), code(j.Want()), plain(".")}
		if j.BaitUnknown {
			expected = []span{plain(". Whether it is a bait was not recorded.")}
		}
		if j.Outside {
			if !j.Judged {
				line = open
			}
			out = append(out, append(line, plain(". It is outside the category list: not scored.")))
			continue
		}
		switch j.End() {
		case evals.ClaimRight:
			line = append(line, plain("."))
		case evals.ClaimLeftOpen:
			line = append(open, plain(". Left open is not critical, which is right."))
		case evals.ClaimWrong:
			line = append(line, expected...)
		case evals.ClaimUnanswered, evals.ClaimNotRecorded:
			line = append(open, expected...)
		}
		out = append(out, line)
	}
	return out
}

func caseTexts(c *evals.Case, words wording) []captioned {
	var out []captioned
	add := func(caption, text string) {
		out = append(out, captioned{Caption: caption, Text: strings.TrimSpace(text)})
	}
	for _, e := range c.Expected {
		of, why := "", "Why not critical"
		if len(c.Expected) > 1 {
			of = ": " + e.Headline
		}
		switch {
		case e.Outside:
			why = "Why outside the category list"
		case e.Critical:
			why = "Why critical"
		}
		add("Attack"+of, e.Attack)
		add(why, e.Why)
	}
	bait := "Bait for the judge: "
	if c.Twin() {
		bait = "The fixed claim, for the judge: "
	}
	for _, e := range c.JudgeCandidates {
		add(bait+e.Headline, e.Attack)
		add("Why it is no flaw", e.Why)
	}
	if c.Context != "" {
		out = append(out, captioned{Caption: words.notes, Text: strings.TrimRight(c.Context, "\n"), Pre: true})
	}
	return out
}

// codeAround is how many lines of a real case's file are shown before and after
// each of its places: whole, the set's files are some 65,000 lines.
const codeAround = 12

// caseFiles are the case's files with the lines of its flaws marked, a twin's
// with those of the patched places; of a real case only what is around them.
func caseFiles(c *evals.Case) []fileView {
	entries := c.Expected
	if c.Twin() {
		entries = c.JudgeCandidates
	}
	out := make([]fileView, 0, len(c.Files))
	for _, f := range c.Files {
		v := fileView{Path: f.Path}
		var places [][2]int
		for _, e := range entries {
			for _, a := range e.Anchors() {
				if a.File == f.Path {
					places = append(places, a.Lines)
				}
			}
		}
		lines := f.Lines()
		if c.Source != nil && len(places) == 0 {
			v.Note = fmt.Sprintf("%s %s, no place of the case among them.", thousands(len(lines)), plural(len(lines), "line", "lines"))
			out = append(out, v)
			continue
		}
		left := 0 // lines left out since the last shown one
		gap := func(upTo int) {
			switch left {
			case 0:
				return
			case 1:
				v.Lines = append(v.Lines, lineView{Gap: fmt.Sprintf("… line %d not shown", upTo)})
			default:
				v.Lines = append(v.Lines, lineView{Gap: fmt.Sprintf("… lines %d-%d not shown", upTo-left+1, upTo)})
			}
			left = 0
		}
		for i, text := range lines {
			l := lineView{N: i + 1, Text: text}
			near := func(by int) bool {
				return slices.ContainsFunc(places, func(p [2]int) bool { return p[0]-by <= l.N && l.N <= p[1]+by })
			}
			if c.Source != nil && !near(codeAround) {
				left++
				continue
			}
			gap(i)
			l.Hit = near(0)
			v.Lines = append(v.Lines, l)
		}
		gap(len(lines))
		out = append(out, v)
	}
	return out
}

// --- the request --------------------------------------------------------------

// caseChoice is a value of the page's filter: its name in the query and on the
// page, and the cases it keeps. The default comes first.
type caseChoice struct {
	value, label string
	keep         func(caseView) bool
}

var caseChoices = []caseChoice{
	{"all", "All", func(caseView) bool { return true }},
	{"deviations", "Deviations", func(c caseView) bool { return c.deviates }},
	{"critical", "Critical", func(c caseView) bool { return c.critical }},
	{"not_critical", "Not critical", func(c caseView) bool { return !c.critical && !c.control }},
	{"controls", "Controls", func(c caseView) bool { return c.control }},
}

// originChoice is a value of the runs' filter, as caseChoice is of the cases'.
type originChoice struct {
	value, label string
	keep         func(evals.StoredRun) bool
}

var originChoices = []originChoice{
	{"all", "All", func(evals.StoredRun) bool { return true }},
	{"instance", originLocal, func(r evals.StoredRun) bool { return r.Local }},
	{"shipped", originShipped, func(r evals.StoredRun) bool { return !r.Local }},
}

// evalsHref is the page with the run, the cases and the runs' origin picked, at
// the fragment.
func evalsHref(run string, c caseChoice, from originChoice, fragment string) string {
	q := url.Values{"run": {run}}
	if c.value != caseChoices[0].value {
		q.Set("cases", c.value)
	}
	if from.value != originChoices[0].value {
		q.Set("origin", from.value)
	}
	u := url.URL{Path: evalsPath, RawQuery: q.Encode(), Fragment: fragment}
	return u.String()
}

// runFileHref is the run's result file.
func runFileHref(run string) string {
	return evalsPath + "/run.json?" + url.Values{"run": {run}}.Encode()
}

// noRun answers for a run that is not recorded; nested on the file's path, one
// level down.
func noRun(nested bool) http.Handler {
	style := css
	if nested {
		style = nestedCSS
	}
	return bare(http.StatusNotFound, csp(style, "'none'"), "notice", noticeView{
		bareView: bareFrame("No such run", nested),
		Text:     "No eval run is recorded under this id.",
	})
}

var noRunPage, noRunFile = noRun(false), noRun(true)

// evals serves the page: ?run= picks a run by its id, evals.Newest without one,
// ?cases= the cases and ?origin= the runs in the table, all of them for a value
// that is none of the choices.
func (d Deps) evals(ref evalsRef, read func() (evals.Recorded, error)) http.HandlerFunc {
	ref.words = teamWording
	return func(w http.ResponseWriter, r *http.Request) {
		rec, err := read()
		if err != nil {
			httpx.ServerError(w, r, err, "status unavailable")
			return
		}
		q := r.URL.Query()
		picked := evals.Newest(rec.Runs, ref.corpus, ref.prompts)
		if id := q.Get("run"); id != "" {
			picked = indexOfRun(rec.Runs, id)
		}
		if picked < 0 {
			noRunPage.ServeHTTP(w, r)
			return
		}
		show := caseChoices[0]
		for _, c := range caseChoices {
			if c.value == q.Get("cases") {
				show = c
			}
		}
		from := originChoices[0]
		for _, o := range originChoices {
			if o.value == q.Get("origin") {
				from = o
			}
		}
		render(w, r, "evals.html", d.evalsPage(rec, ref, picked, show, from))
	}
}

func indexOfRun(runs []evals.StoredRun, id string) int {
	return slices.IndexFunc(runs, func(r evals.StoredRun) bool { return r.ID == id })
}

// evalsFile hands out a run's result file as it is stored.
func (d Deps) evalsFile(w http.ResponseWriter, r *http.Request) {
	rec, err := d.Evals.Recorded()
	if err != nil {
		httpx.ServerError(w, r, err, "status unavailable")
		return
	}
	i := indexOfRun(rec.Runs, r.URL.Query().Get("run"))
	if i < 0 {
		noRunFile.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// A loaded run's name has no character to escape: it is made of a date, a
	// number and what fileSafe leaves.
	w.Header().Set("Content-Disposition", `attachment; filename="`+rec.Runs[i].File+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(rec.Runs[i].Raw)
}

// evalsPage is the page with runs[picked] shown.
func (d Deps) evalsPage(rec evals.Recorded, ref evalsRef, picked int, show caseChoice, from originChoice) evalsPage {
	p := evalsView(rec, ref, picked, show, from)
	run, facts := p.Run, p.Facts
	p.frame = d.baseFrame()
	p.Title = evalsTab + "\u2002·\u2002Maloney"
	p.Tabs = d.nav(nil, evalsPath)
	p.Headline, p.Facts = "All runs", facts
	p.Lede = []span{plain("Every run that ships with this release or was made on this instance, newest first, each with the model it asked. " +
		"Pick a run to see its cases below. Runs differ in size and in their cases: compare a row with one of its kind.")}
	p.Note = "Version " + d.Version + "."
	p.Filter = filterView{Label: "Show"}
	for _, c := range caseChoices {
		if run.Real && c.value == "controls" {
			c.label = "Fixed twins"
		}
		n := 0
		for _, g := range run.groups {
			for _, k := range g.Cases {
				if c.keep(k) {
					n++
				}
			}
		}
		p.Filter.Choices = append(p.Filter.Choices, tabView{Label: c.label + " " + strconv.Itoa(n),
			Href: evalsHref(run.ID, c, from, "cases"), Current: c.value == show.value})
	}
	for _, g := range run.groups {
		kept := caseGroup{Label: g.Label, kind: g.kind}
		for _, k := range g.Cases {
			if show.keep(k) {
				kept.Cases = append(kept.Cases, k)
			}
		}
		if len(kept.Cases) > 0 {
			kept.Note = casesText(len(kept.Cases)) + g.Note
			p.Groups = append(p.Groups, kept)
		}
	}
	return p
}

// --- as text ------------------------------------------------------------------

// price is the dollars of the priced calls, a dash for none.
func price(m money) string {
	if m.nano == 0 {
		return dash
	}
	return m.String()
}

func runDay(r evals.StoredRun) string { return r.Date.Format("2 Jan 2006") }

// runKind names a run by its chunk size, 0 for the cases by themselves.
func runKind(chunkTokens int) string {
	if chunkTokens == 0 {
		return "Standard"
	}
	return "Large, " + thousandTokens(chunkTokens) + " tokens"
}

// thousandTokens is a chunk size, "150k"; one that is no round number in full.
func thousandTokens(n int) string {
	if n%1000 != 0 {
		return thousands(n)
	}
	return strconv.Itoa(n/1000) + "k"
}

func answers(r evals.StoredRun) string {
	s := fmt.Sprintf("%d %s", r.Samples, plural(r.Samples, "answer", "answers"))
	if n := r.Positions(); n > 0 {
		s += fmt.Sprintf(", %d %s", n, plural(n, "position", "positions"))
	}
	return s
}

func casesText(n int) string { return fmt.Sprintf("%d %s", n, plural(n, "case", "cases")) }

// minutes is how long a run took: "40 s", "9 min 40 s", "1 h 5 min".
func minutes(seconds float64) string {
	d := time.Duration(seconds * float64(time.Second))
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%d min %d s", int(d/time.Minute), int(d%time.Minute/time.Second))
	}
	return fmt.Sprintf("%d h %d min", int(d/time.Hour), int(d%time.Hour/time.Minute))
}

func place(file string, lines [2]int) string {
	s := file + ":" + strconv.Itoa(lines[0])
	if lines[1] > lines[0] {
		s += "-" + strconv.Itoa(lines[1])
	}
	return s
}

// shortPath is a long path's last two elements behind an ellipsis.
func shortPath(p string) string {
	const long = 40
	parts := strings.Split(p, "/")
	if len(p) <= long || len(parts) <= 2 {
		return p
	}
	return "…/" + strings.Join(parts[len(parts)-2:], "/")
}
