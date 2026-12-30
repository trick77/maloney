package status

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// The statistics tabs: the store's figures of one team over the last
// PeriodDays. A rate, chart or percentile over too few rows is withheld, with
// the reason in its place.

// PeriodDays is how many calendar days the statistics cover, today included.
const PeriodDays = 30

// Below these counts a figure is withheld.
const (
	minReported  = 10
	minChartDays = 7
	minTimed     = 20
	minFetches   = 20
	minPRBar     = 2
)

// topCategories is how many categories are ranked by name.
const topCategories = 5

const (
	dash     = "–"
	noCall   = "no model call"
	noPriced = "no priced call"
	noList   = "repository list not loaded yet"
	noRepo   = "no repository to scan"
)

var (
	fewReported = fmt.Sprintf("fewer than %d reported findings", minReported)
	fewCritical = fmt.Sprintf("fewer than %d critical findings", minReported)
	fewCalls    = fmt.Sprintf("fewer than %d calls", minTimed)
	fewFetches  = fmt.Sprintf("fewer than %d fetches", minFetches)
	fewScanDays = fmt.Sprintf("fewer than %d daily runs", minChartDays)
	fewDays     = fmt.Sprintf("No chart before %d daily runs.", minChartDays)
)

// period is the statistics window at now: the local midnight PeriodDays-1
// days ago (time.Date, so a DST change moves no midnight).
func period(now time.Time) store.StatsWindow {
	y, m, dd := now.Date()
	since := time.Date(y, m, dd-(PeriodDays-1), 0, 0, 0, 0, now.Location())
	return store.StatsWindow{Since: since, SinceDay: since.Format(time.DateOnly)}
}

// periodText is the window at now in a sentence.
func periodText(now time.Time) string {
	return fmt.Sprintf("the last %d days, %s to %s", PeriodDays, period(now).Since.Format("Jan 2"), now.Format("Jan 2"))
}

// --- view model ---------------------------------------------------------------

// tile is one figure; NA is a withheld one, Note then says why. Meter is the
// width of its ratio bar, "" for none; Tone colours it, "" is plain.
type tile struct {
	Label, Title    string
	Value, Of, Note string
	NA              bool
	Meter, Tone     string
}

// bar is a row of a ranking: Width is its length, "" for none, Tone as a
// tile's.
type bar struct {
	Label, Title              string
	Value, Share, Width, Tone string
	Code                      bool
}

// segment is a part of a whole; Class ties the bar's piece to its row. X is
// "" for the first piece of the bar. Unpriced is a cost's note, "" for none.
type segment struct {
	Class, Label, Title    string
	Value, Share, Unpriced string
	X, Width               string
}

// split is a whole and its parts: Bar the non-empty ones, Rows all.
type split struct {
	Aria      string
	Bar, Rows []segment
}

type findingsStats struct {
	Funnel      []tile
	Statuses    []bar
	Critical    []tile
	Categories  []bar
	CriticalSub string
	// PRs is nil for a scan-only team, and PRStates zero.
	PRs      []tile
	PRStates split
	Open     []tile
	Ages     []bar
	Fixed    []tile
	List     listView
}

type costStats struct {
	Cost  []tile
	Kinds split
	Chart *chartView
	// NoChart is why days show without a chart, "" otherwise.
	NoChart string
	Days    []dayCostView
	Tokens  []tile
	Lanes   split
	// Reasoning is the part of the output lane, Unsplit the input the
	// endpoint reported without lanes, "" for none.
	Reasoning string
	Unsplit   string
	// Project is the one project all Repos are in, "" when there are more and
	// each row names its own.
	Project, Noun string
	Repos         []repoCostView
}

type dayCostView struct {
	Day, Cost, Unpriced string
}

// chartView is the cost per day: a slot per calendar day of the period, all
// geometry in percent of the plot.
type chartView struct {
	Aria                string
	First, Middle, Last string
	Ticks               []tick
	Slots               []slot
	// LimitY is "" without a limit.
	LimitY, Limit string
}

type tick struct {
	Y, Text string
}

// slot is a day's column; BarY is "" for a day without a bar. Over: it
// reached the limit.
type slot struct {
	Title      string
	X, W       string
	BarX, BarW string
	BarY, BarH string
	Over       bool
}

type repoCostView struct {
	Project, Repo              string
	Cost, Last                 cell
	CostUnpriced, LastUnpriced string
	Share, Width               string
}

type operationsStats struct {
	Coverage []tile
	Ended    []bar
	Model    []tile
	Outcomes []bar
	AllOK    bool
	Forge    []tile
	// Project is the one project all Files are in, as costStats has it.
	Project, Noun string
	Files         []repoFilesView
}

type repoFilesView struct {
	Project, Repo   string
	Read, Unchanged string
	Left            cell
	Of              string
}

// --- findings -----------------------------------------------------------------

func findingsOf(ctx context.Context, d Deps, t *config.Team, now time.Time) (findingsStats, []span, error) {
	w := period(now)
	f, err := store.FindingStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return findingsStats{}, nil, err
	}
	// What is open now is the held repositories' alone; what happened in the
	// period happened, whoever holds the repository since.
	repos := d.repoList(t)
	l, err := store.LifecycleStats(ctx, d.DB, t.Slug, w, now, repos.holds)
	if err != nil {
		return findingsStats{}, nil, err
	}
	open, err := store.OpenCritical(ctx, d.DB, t.Slug, repos.holds)
	if err != nil {
		return findingsStats{}, nil, err
	}
	list, err := listOf(ctx, d, t, repos, now)
	if err != nil {
		return findingsStats{}, nil, err
	}
	v := findingsStats{List: list}
	v.funnel(f, t)
	v.critical(f, t)
	if !t.ScanOnly {
		p, err := store.PRStats(ctx, d.DB, t.Slug, w, now, repos.holds)
		if err != nil {
			return findingsStats{}, nil, err
		}
		v.reportPRs(p, now)
	}
	v.lifecycle(l, t)
	return v, append(criticalLede(open, d.wording(), !t.ScanOnly), plain(" The figures cover %s.", periodText(now))), nil
}

// lifecycle is what is open now, by age, and what was fixed in the period.
func (v *findingsStats) lifecycle(l store.LifecycleFigures, t *config.Team) {
	critical, notCritical, most := 0, 0, 0
	for _, b := range l.Open {
		critical += b.Critical
		notCritical += b.NotCritical
		most = max(most, b.Critical+b.NotCritical)
	}
	v.Open = []tile{{Label: "Critical", Title: "open now, whatever their age", Value: strconv.Itoa(critical)},
		{Label: "Not critical", Title: reportingOf(t).notCritical, Value: strconv.Itoa(notCritical)}}
	for _, b := range l.Open {
		from, to := int(b.From/(24*time.Hour)), int(b.To/(24*time.Hour))
		label := fmt.Sprintf("%d to %d days", from, to)
		switch {
		case b.From == 0:
			label = fmt.Sprintf("Under %d days", to)
		case b.To == 0:
			label = fmt.Sprintf("%d days and more", from)
		}
		n := b.Critical + b.NotCritical
		v.Ages = append(v.Ages, bar{Label: label, Title: "since they were first found", Value: strconv.Itoa(n),
			Share: fmt.Sprintf("%d critical", b.Critical), Width: width(n, most)})
	}
	for _, f := range []struct {
		verdict string
		store.ResolvedFigures
	}{{"critical", l.Critical}, {"not critical", l.NotCritical}} {
		median := tile{Label: "Median time to fix, " + f.verdict, Title: "from the first find to the scan that found it fixed"}
		if f.Median != nil {
			median.Value = compact(*f.Median)
		} else {
			median = median.withheld("none fixed")
		}
		v.Fixed = append(v.Fixed, tile{Label: "Fixed, " + f.verdict, Title: "found fixed in the period and not found again since",
			Value: strconv.Itoa(f.N)}, median)
	}
}

func (v *findingsStats) funnel(f store.FindingFigures, t *config.Team) {
	total, most := 0, 0
	for _, s := range statusCounts {
		total += f.ByStatus[s.status]
		most = max(most, f.ByStatus[s.status])
	}
	for _, s := range statusCounts {
		if t.ScanOnly && s.status == store.FindingMuted {
			continue
		}
		n := f.ByStatus[s.status]
		v.Statuses = append(v.Statuses, bar{Label: capital(s.label), Title: s.title, Value: strconv.Itoa(n), Width: width(n, most)})
	}
	v.Funnel = []tile{{Label: "Findings created", Title: "every finding the model raised", Value: strconv.Itoa(total)}}
	if t.ScanOnly {
		return
	}
	muted := tile{Label: "Muted", Title: "findings reported in the period and marked a false positive since"}
	if f.Reported >= minReported {
		muted.Value = percent(f.ReportedMuted, f.Reported)
		muted.Note = fmt.Sprintf("%d of %d reported", f.ReportedMuted, f.Reported)
	} else {
		muted = muted.withheld(fewReported)
	}
	v.Funnel = append(v.Funnel, muted)
}

// tooFew is why the figures over the critical findings are withheld, "" for
// enough of them: counted as reported, or for a scan-only team, which reports
// none, as created.
func tooFew(f store.FindingFigures, t *config.Team) string {
	n := f.Reported
	if t.ScanOnly {
		n = f.ByStatus[store.FindingCritical]
	}
	if n < minReported {
		return reportingOf(t).few
	}
	return ""
}

func (v *findingsStats) critical(f store.FindingFigures, t *config.Team) {
	if few := tooFew(f, t); few != "" {
		v.Critical = []tile{tile{Label: "Categories"}.withheld(few)}
		return
	}
	v.Critical = []tile{{Label: "Critical", Value: strconv.Itoa(f.ByStatus[store.FindingCritical])},
		{Label: "Categories", Value: strconv.Itoa(len(f.Categories))}}
	more, others := 0, 0
	for i, c := range f.Categories {
		if i >= topCategories {
			more += c.N
			others++
			continue
		}
		// The column is free text: only the scan's own ids are printed.
		b := bar{Label: "Unknown", Value: strconv.Itoa(c.N), Width: width(c.N, f.Categories[0].N)}
		if slices.Contains(scan.Categories, c.Category) {
			b.Label, b.Code = c.Category, true
		}
		v.Categories = append(v.Categories, b)
	}
	if others > 0 {
		v.CriticalSub = fmt.Sprintf("%d more in %d other %s.", more, others, plural(others, "category", "categories"))
	}
}

func (v *findingsStats) reportPRs(p store.PRFigures, now time.Time) {
	toClose := tile{Label: "Median time to close", Title: "from the first opening to the merge or decline"}
	if p.MedianToClose != nil {
		toClose.Value = compact(*p.MedianToClose)
	} else {
		toClose = toClose.withheld("none closed")
	}
	oldest := tile{Label: "Oldest open", Title: "age of the report PR open for the longest time"}
	if p.OldestOpen != nil {
		oldest.Value = compact(now.Sub(*p.OldestOpen))
	} else {
		oldest = oldest.withheld("none open")
	}
	v.PRs = []tile{toClose, oldest,
		{Label: "Reopens", Title: "declined report PRs opened again", Value: strconv.Itoa(p.Reopens)}}
	v.PRStates = splitOf("Report PRs by state", strconv.FormatInt, []part{
		{label: "merged", n: int64(p.Merged)},
		{label: "declined", n: int64(p.Declined)},
		{label: "open now", title: "whatever their age", n: int64(p.Open)},
	})
	if p.Merged+p.Declined+p.Open < minPRBar {
		v.PRStates.Bar = nil
	}
}

// --- cost ---------------------------------------------------------------------

func costOf(ctx context.Context, d Deps, t *config.Team, now time.Time) (costStats, []span, error) {
	w := period(now)
	c, err := store.CostStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, nil, err
	}
	f, err := store.FindingStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, nil, err
	}
	tokens, err := store.TokenStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, nil, err
	}
	repos, err := store.RepoCosts(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, nil, err
	}
	v := costStats{Noun: t.Forge.ProjectNoun()}
	v.cost(c, f, t)
	for _, day := range c.Days {
		text, unpriced := priced(day.NanoUSD, day.Calls, day.UnpricedCalls)
		v.Days = append(v.Days, dayCostView{Day: shortDay(day.Day), Cost: text, Unpriced: unpriced})
	}
	if len(c.Days) >= minChartDays {
		v.Chart = chart(c.Days, w.Since, d.Scan.MaxNanoUSDPerDay)
	} else if len(c.Days) > 0 {
		v.NoChart = fewDays
	}
	v.tokens(tokens)
	projects := map[string]bool{}
	spent := make([]int64, len(repos))
	for i, r := range repos {
		spent[i] = r.NanoUSD
	}
	shown := allot(spent)
	for i, r := range repos {
		v.Repos = append(v.Repos, repoCostRow(r, shown[i], c.NanoUSD))
		projects[repoKey(r.Project, "").Project] = true
	}
	if len(projects) == 1 {
		v.Project = repos[0].Project
	}
	return v, v.lede(c, d.Scan.MaxNanoUSDPerDay, now), nil
}

// lede is the period's cost in a sentence: the total, the average day, the
// days that reached the limit as it is now.
func (v *costStats) lede(c store.CostFigures, limit int64, now time.Time) []span {
	total, average := v.Cost[0], v.Cost[1]
	if total.NA {
		return []span{plain("No priced model call in %s.", periodText(now))}
	}
	out := []span{strong("%s", total.Value), plain(" in %s", periodText(now))}
	if c.UnpricedCalls > 0 {
		out = append([]span{plain("At least ")}, out...)
	}
	if !average.NA {
		out = append(out, plain(": "), strong("%s", average.Value), plain(" on an average day"))
	}
	out = append(out, plain("."))
	reached := 0
	for _, day := range c.Days {
		if limit > 0 && day.NanoUSD >= limit {
			reached++
		}
	}
	if reached > 0 {
		out = append(out, plain(" %s %s reached the %s limit.", capital(words(reached)), plural(reached, "day", "days"), usd(limit)))
	}
	return out
}

func (v *costStats) cost(c store.CostFigures, f store.FindingFigures, t *config.Team) {
	total := tile{Label: "Total", Title: "model calls made in the period"}
	switch c.Calls {
	case 0:
		total = total.withheld(noCall)
	case c.UnpricedCalls:
		total = total.withheld(fmt.Sprintf("%d unpriced", c.UnpricedCalls))
	default:
		total.Value, total.Note = priced(c.NanoUSD, c.Calls, c.UnpricedCalls)
	}
	v.Cost = []tile{total}

	critical := f.ByStatus[store.FindingCritical]
	per := tile{Label: "Per critical finding", Title: "total / critical findings created in the period"}
	few := tooFew(f, t)
	switch {
	case few != "":
		per = per.withheld(few)
	case critical == 0:
		per = per.withheld("no critical finding")
	case total.NA:
		per = per.withheld(noPriced)
	default:
		per.Value = usd(c.NanoUSD / int64(critical))
		per.Note = notes(unpricedNote(c.UnpricedCalls), fmt.Sprintf("%d critical", critical))
	}
	scans := tile{Label: "Per completed scan", Title: "total / scans completed in the period"}
	switch {
	case c.CompletedScans == 0:
		scans = scans.withheld("no completed scan")
	case total.NA:
		scans = scans.withheld(noPriced)
	default:
		scans.Value = usd(c.NanoUSD / int64(c.CompletedScans))
		scans.Note = notes(unpricedNote(c.UnpricedCalls),
			fmt.Sprintf("%d %s", c.CompletedScans, plural(c.CompletedScans, "scan", "scans")))
	}
	average, highest := dayTiles(c.Days)
	v.Cost = append(v.Cost, average, highest, per, scans)

	kinds := []part{{label: "scan", n: c.ByKind[store.CallScan], unpriced: c.UnpricedByKind[store.CallScan]},
		{label: "judge", title: "every judge round", n: c.ByKind[store.CallJudge], unpriced: c.UnpricedByKind[store.CallJudge]},
		{label: "profile", title: "the call that profiles a repository before its scan", n: c.ByKind[store.CallProfile],
			unpriced: c.UnpricedByKind[store.CallProfile]}}
	for i, m := range allot([]int64{kinds[0].n, kinds[1].n, kinds[2].n}) {
		kinds[i].text = m.String()
	}
	v.Kinds = splitOf("Cost by call kind", nil, kinds)
}

// dayTiles are the average and the highest of the scan days, oldest first: of
// equal days the earliest is the highest. A day without a priced call counts
// for the average, never as the highest.
func dayTiles(days []store.DayCost) (average, highest tile) {
	average = tile{Label: "Average day", Title: "cost of the daily runs in the period / daily runs"}
	highest = tile{Label: "Highest day", Title: "the daily run in the period that cost most"}
	if len(days) < minChartDays {
		return average.withheld(fewScanDays), highest.withheld(fewScanDays)
	}
	var sum int64
	var unpriced int
	var top *store.DayCost
	for i, d := range days {
		sum += d.NanoUSD
		unpriced += d.UnpricedCalls
		if d.Calls > d.UnpricedCalls && (top == nil || d.NanoUSD > top.NanoUSD) {
			top = &days[i]
		}
	}
	if top == nil {
		return average.withheld(noPriced), highest.withheld(noPriced)
	}
	average.Value = usd(sum / int64(len(days)))
	average.Note = notes(unpricedNote(unpriced), fmt.Sprintf("%d daily runs", len(days)))
	highest.Value, highest.Note = usd(top.NanoUSD), "On "+shortDay(top.Day)
	return average, highest
}

func (v *costStats) tokens(t store.TokenFigures) {
	eff := tile{Label: "Effective per 1M tokens", Title: "cost / tokens, all lanes together; priced calls only"}
	if t.PricedTokens > 0 {
		eff.Value = effective(t.PricedNanoUSD, t.PricedTokens)
	} else {
		eff = eff.withheld(noPriced)
	}
	hit := tile{Label: "Cache hit rate", Title: "input tokens read from the cache / all input tokens"}
	if t.Input > 0 {
		hit.Value = percent(t.CacheRead, t.Input)
	} else {
		hit = hit.withheld("no input tokens")
	}
	v.Tokens = []tile{eff, {Label: "Tokens", Title: "input and output", Value: count(t.Input + t.Output)}, hit}
	v.Lanes = splitOf("Tokens by lane", func(n int64, _ int) string { return count(n) }, []part{
		{label: "cache read", title: "input tokens served from the cache", n: t.CacheRead},
		{label: "input, uncached", title: "input tokens billed at the full input rate", n: t.InputUncached},
		{label: "cache write", title: "input tokens written to the cache", n: t.CacheWrite},
		{label: "output", title: "output tokens, reasoning included", n: t.Output},
	})
	v.Reasoning = count(t.Reasoning)
	if n := t.Input - t.InputUncached - t.CacheRead - t.CacheWrite; n > 0 {
		v.Unsplit = count(n)
	}
}

func repoCostRow(r store.RepoCost, shown money, total int64) repoCostView {
	v := repoCostView{Project: r.Project, Repo: r.Repo, Cost: cell{Text: dash, Title: noPriced},
		Last: cell{Text: dash, Title: "no priced call in its newest scan"}, Share: dash,
		CostUnpriced: unpricedNote(r.UnpricedCalls), LastUnpriced: unpricedNote(r.LastScanUnpricedCalls)}
	if r.NanoUSD > 0 {
		v.Cost = cell{Text: shown.String()}
	}
	if r.LastScanNanoUSD > 0 {
		v.Last = cell{Text: usd(r.LastScanNanoUSD)}
	}
	if total > 0 {
		v.Share, v.Width = percent(r.NanoUSD, total), width(r.NanoUSD, total)
	}
	return v
}

// chart lays the days out over the period's calendar days from since on.
func chart(days []store.DayCost, since time.Time, limit int64) *chartView {
	by := make(map[string]store.DayCost, len(days))
	top := limit
	for _, d := range days {
		by[d.Day] = d
		top = max(top, d.NanoUSD)
	}
	full := float64(max(top, 1))
	height := func(nano int64) float64 { return 100 * float64(nano) / full }
	y := func(nano int64) string { return attr(100 - height(nano)) }

	date := func(i int) string { return since.AddDate(0, 0, i).Format(time.DateOnly) }
	v := &chartView{First: shortDay(date(0)), Middle: shortDay(date(PeriodDays / 2)), Last: shortDay(date(PeriodDays - 1))}
	v.Aria = "Cost per daily run, " + shortDay(date(0)) + " to " + shortDay(date(PeriodDays-1)) + "; figures in the list below"
	// The limit heads the plot, and halves of it are the ticks, unless a day
	// went over it.
	step := tickStep(top)
	if top == limit && limit >= 2 {
		step = limit / 2
	}
	for n := int64(0); n <= top; n += step {
		v.Ticks = append(v.Ticks, tick{Y: y(n), Text: strings.TrimSuffix(usd(n), ".00")})
	}
	const slotWidth, barShare = 100.0 / PeriodDays, 0.86
	for i := range PeriodDays {
		x := float64(i) * slotWidth
		s := slot{X: attr(x), W: attr(slotWidth), Title: shortDay(date(i)) + " no run"}
		if d, ok := by[date(i)]; ok {
			text, unpriced := priced(d.NanoUSD, d.Calls, d.UnpricedCalls)
			s.Title = strings.TrimSpace(shortDay(d.Day) + " " + text + " " + unpriced)
			if d.NanoUSD > 0 {
				s.BarX, s.BarW, s.BarY = attr(x+slotWidth*(1-barShare)/2), attr(slotWidth*barShare), y(d.NanoUSD)
				s.BarH, s.Over = attr(height(d.NanoUSD)), limit > 0 && d.NanoUSD >= limit
			}
		}
		v.Slots = append(v.Slots, s)
	}
	if limit > 0 {
		v.LimitY, v.Limit = y(limit), usd(limit)+" per day"
	}
	return v
}

// tickStep is the round amount (1, 2 or 5 times a power of ten, a cent at
// least) that divides top into four steps at most.
func tickStep(top int64) int64 {
	for base := int64(10_000_000); ; base *= 10 {
		for _, f := range []int64{1, 2, 5} {
			if top/(base*f) <= 4 {
				return base * f
			}
		}
	}
}

// --- operations ---------------------------------------------------------------

func operationsOf(ctx context.Context, d Deps, t *config.Team, now time.Time) (operationsStats, []span, error) {
	w := period(now)
	list := d.repoList(t)
	c, err := store.CoverageStats(ctx, d.DB, t.Slug, w, list.holds)
	if err != nil {
		return operationsStats{}, nil, err
	}
	repos, err := d.repos(ctx, t, list)
	if err != nil {
		return operationsStats{}, nil, err
	}
	calls, err := store.CallStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return operationsStats{}, nil, err
	}
	forge, err := store.ForgeStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return operationsStats{}, nil, err
	}
	known := knownRepos{listed: list.loaded, through: map[store.RepoRef]bool{}}
	for _, r := range heldOf(repos) {
		through := false
		if r.Status != nil {
			st := r.Status.LastScan.Status
			through = st == store.ScanTooLarge || st == store.ScanAbandoned
		}
		known.through[repoKey(r.Project, r.Repo)] = through
	}
	for _, ref := range c.EverCompleted {
		known.through[repoKey(ref.Project, ref.Repo)] = true
	}
	files, err := store.FileCoverages(ctx, d.DB, t.Slug)
	if err != nil {
		return operationsStats{}, nil, err
	}
	v := operationsStats{Noun: t.Forge.ProjectNoun()}
	v.coverage(c, known)
	v.model(calls)
	v.forge(forge)
	projects := map[string]bool{}
	for _, f := range files {
		v.Files = append(v.Files, repoFilesRow(f))
		projects[repoKey(f.Project, "").Project] = true
	}
	if len(projects) == 1 {
		v.Project = files[0].Project
	}
	lede := []span{plain("No model call in %s.", periodText(now))}
	if calls.Calls > 0 {
		lede = []span{strong("%s of %s", thousands(calls.ByOutcome[llm.OutcomeOK.String()]), thousands(calls.Calls)),
			plain(" model calls came back ok in %s.", periodText(now))}
	}
	return v, lede, nil
}

func repoFilesRow(f store.FileCoverage) repoFilesView {
	v := repoFilesView{Project: f.Project, Repo: f.Repo, Read: thousands(f.Read), Unchanged: thousands(f.Unchanged),
		Left: cell{Text: dash, Title: "not known until the next scan"}}
	if f.Left != nil {
		v.Left, v.Of = cell{Text: thousands(*f.Left)}, " of "+thousands(f.Total)
	}
	return v
}

// knownRepos are the repos the team holds (heldOf), scanned or listed. through
// says that the first round is over for one: it has a completed scan, or its
// newest scan ended without one (too large, abandoned). listed is false until
// the team's list is loaded: more repos may exist then.
type knownRepos struct {
	listed  bool
	through map[store.RepoRef]bool
}

func (v *operationsStats) coverage(c store.CoverageFigures, known knownRepos) {
	done := map[store.RepoRef]bool{}
	for _, ref := range c.Completed {
		done[repoKey(ref.Project, ref.Repo)] = true
	}
	repos := tile{Label: "Repositories scanned", Title: "with a scan completed in the period, of all known"}
	switch n := len(known.through); {
	case !known.listed:
		repos.Title = "with a scan completed in the period"
		repos.Value, repos.Note = strconv.Itoa(len(done)), capital(noList)
	case n > 0:
		repos.Value, repos.Of = strconv.Itoa(len(done)), fmt.Sprintf(" of %d", n)
		repos.Meter = attr(100 * float64(len(done)) / float64(n))
	default:
		repos = repos.withheld(noRepo)
	}

	round := tile{Label: "Days per round", Title: "median time between a repository's two newest completed scans"}
	finished := true
	for _, through := range known.through {
		finished = finished && through
	}
	switch rounds := medianOf(c.Rounds); {
	case !known.listed:
		round = round.withheld(noList)
	case len(known.through) == 0:
		round = round.withheld(noRepo)
	case !finished:
		round = round.withheld("first round not finished")
	case rounds == nil:
		round = round.withheld("no second round yet")
	default:
		round.Value = decimal(rounds.Hours() / 24)
	}

	skipped := tile{Label: "Files skipped", Title: "too large, binary or no text a chunk can show, of the files of the scans ended in the period"}
	if c.FilesTotal > 0 {
		skipped.Value = percent(c.FilesSkipped, c.FilesTotal)
		skipped.Note = fmt.Sprintf("%s of %s files", thousands(int(c.FilesSkipped)), thousands(int(c.FilesTotal)))
	} else {
		skipped = skipped.withheld("no files in ended scans")
	}
	v.Coverage = []tile{repos, round, skipped}
	v.Ended = []bar{
		{Label: "Too large", Title: "over the clone size limit", Value: strconv.Itoa(c.TooLarge)},
		{Label: "Abandoned", Title: "given up: head moved, too many failures, repository or branch gone", Value: strconv.Itoa(c.Abandoned)},
		{Label: "Chunk limit", Title: "completed at the chunk limit, the next scan goes on with the files left", Value: strconv.Itoa(c.ChunkLimit)},
	}
}

// outcomes are the call outcomes but ok as shown, most frequent first, a tie
// in this order.
var outcomes = []struct {
	outcome      llm.Outcome
	label, title string
}{
	{llm.OutcomeTimedOut, "timed out", ""},
	{llm.OutcomeRateLimited, "rate limited", ""},
	{llm.OutcomeUnparseable, "unparseable", "the answer was not the JSON asked for"},
	{llm.OutcomeTooLarge, "too large", "the prompt was over the model's limit"},
	{llm.OutcomeError, "error", "anything else: the connection, a server error, a refused key"},
}

func (v *operationsStats) model(c store.CallFigures) {
	okCalls := c.ByOutcome[llm.OutcomeOK.String()]
	ok := tile{Label: "Calls ok"}
	if c.Calls > 0 {
		ok.Value, ok.Note = percent(okCalls, c.Calls), fmt.Sprintf("%d of %d calls", okCalls, c.Calls)
	} else {
		ok = ok.withheld(noCall)
	}
	p50 := tile{Label: "Call duration p50", Title: "half the calls took no longer"}
	p95 := tile{Label: "Call duration p95", Title: "95 of 100 calls took no longer"}
	if c.Timed >= minTimed && c.P50 != nil && c.P95 != nil {
		p50.Value, p95.Value = took(*c.P50), took(*c.P95)
	} else {
		p50, p95 = p50.withheld(fewCalls), p95.withheld(fewCalls)
	}
	judge := tile{Label: "Judge rounds per chunk", Title: "average over the chunks with findings to judge"}
	if c.JudgeFirstRounds > 0 {
		judge.Value = decimal(float64(c.JudgeCalls) / float64(c.JudgeFirstRounds))
	} else {
		judge = judge.withheld("no judge call")
	}
	v.Model = []tile{ok, p50, p95, judge}

	v.AllOK = c.Calls > 0 && okCalls == c.Calls
	var failed []part
	rest := c.Calls - okCalls
	for _, o := range outcomes {
		n := c.ByOutcome[o.outcome.String()]
		rest -= n
		failed = append(failed, part{label: o.label, title: o.title, n: int64(n)})
	}
	failed = append(failed, part{label: "other", n: int64(rest)})
	slices.SortStableFunc(failed, func(a, b part) int { return cmp.Compare(b.n, a.n) })
	for _, p := range failed {
		if p.n > 0 {
			v.Outcomes = append(v.Outcomes, bar{Label: capital(p.label), Title: p.title, Value: strconv.FormatInt(p.n, 10),
				Share: percent(p.n, int64(c.Calls)), Width: width(p.n, failed[0].n)})
		}
	}
}

func (v *operationsStats) forge(f store.ForgeFigures) {
	p50 := tile{Label: "Fetch p50", Title: "half the clone fetches took no longer"}
	if f.FetchP50 != nil {
		p50.Value = took(*f.FetchP50)
	} else {
		p50 = p50.withheld("no fetch")
	}
	p95 := tile{Label: "Fetch p95", Title: "95 of 100 clone fetches took no longer"}
	if f.Fetches >= minFetches && f.FetchP95 != nil {
		p95.Value = took(*f.FetchP95)
	} else {
		p95 = p95.withheld(fewFetches)
	}
	largest := tile{Label: "Largest clone", Title: "size on disk after a fetch"}
	if f.MaxSizeBytes != nil {
		largest.Value = size(*f.MaxSizeBytes)
	} else {
		largest = largest.withheld("none measured")
	}
	fetches := tile{Label: "Fetches", Title: "clone fetches, failed ones included", Value: strconv.Itoa(f.Fetches)}
	var failed, tooLarge string
	if f.Failed > 0 {
		failed = fmt.Sprintf("%d failed", f.Failed)
	}
	if f.TooLarge > 0 {
		tooLarge = fmt.Sprintf("%d too large", f.TooLarge)
	}
	fetches.Note = notes(failed, tooLarge)
	v.Forge = []tile{p50, p95, largest, fetches,
		{Label: "API errors", Title: "failed requests to the forge's API", Value: strconv.Itoa(f.APIErrors)}}
}

// --- figures as text ------------------------------------------------------------

// withheld is the tile without its figure, reason in its place.
func (t tile) withheld(reason string) tile {
	return tile{Label: t.Label, Title: t.Title, Value: dash, Note: capital(reason), NA: true}
}

// part is a part of a whole before it is laid out; unpriced are the calls a
// cost lacks. text is n as text, for figures not printed one by one.
type part struct {
	label, title string
	n            int64
	text         string
	unpriced     int
}

// splitOf lays the parts out over their sum, a colour each in their order;
// text prints a part's figure (strconv.FormatInt's signature, base 10), nil
// when each has its own. A part of unpriced calls alone has a dash.
func splitOf(what string, text func(int64, int) string, parts []part) split {
	var total, before int64
	for _, p := range parts {
		total += p.n
	}
	var v split
	said := make([]string, 0, len(parts))
	for i, p := range parts {
		if text != nil {
			p.text = text(p.n, 10)
		}
		s := segment{Class: "k" + strconv.Itoa(i+1), Label: capital(p.label), Title: p.title, Value: p.text,
			Unpriced: unpricedNote(p.unpriced)}
		if p.n == 0 && p.unpriced > 0 {
			s.Value = dash
		} else if total > 0 {
			s.Share = percent(p.n, total)
		}
		v.Rows = append(v.Rows, s)
		figure := strings.TrimSpace(p.label + " " + s.Value + " " + s.Unpriced)
		said = append(said, figure)
		if p.n > 0 {
			s.Title, s.Width = capital(figure)+", "+s.Share, width(p.n, total)
			if before > 0 {
				s.X = width(before, total)
			}
			v.Bar = append(v.Bar, s)
			before += p.n
		}
	}
	v.Aria = what + ": " + strings.Join(said, ", ")
	return v
}

// attr is a percentage as an SVG attribute.
func attr(p float64) string { return strconv.FormatFloat(p, 'f', 2, 64) + "%" }

// width is n of whole as an SVG attribute, "" for nothing to draw.
func width[N int | int64](n, whole N) string {
	if n <= 0 || whole <= 0 {
		return ""
	}
	return attr(100 * float64(n) / float64(whole))
}

// percent is n of whole for people: whole numbers, one decimal under 10 %.
func percent[N int | int64](n, whole N) string {
	p := 100 * float64(n) / float64(whole)
	switch {
	case n == 0:
		return "0%"
	case p < 0.05:
		return "<\u00a00.1%"
	case p < 9.95:
		return strconv.FormatFloat(p, 'f', 1, 64) + "%"
	}
	return strconv.FormatFloat(p, 'f', 0, 64) + "%"
}

// decimal is a small average: one decimal.
func decimal(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) }

// priced is a cost as dayRow shows it: a dash without a priced call, the
// unpriced ones noted beside it.
func priced(nano int64, calls, unpriced int) (cost, note string) {
	cost = dash
	if calls > unpriced {
		cost = usd(nano)
	}
	return cost, unpricedNote(unpriced)
}

// unpricedNote marks a cost as a floor: n calls without a price are not in
// it. "" for none.
func unpricedNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("+ %d unpriced", n)
}

// notes joins what is there of a and b.
func notes(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + ", " + b
}

// effective is the price paid per million tokens: cents, finer under a
// dollar.
func effective(nano, tokens int64) string {
	per := int64(math.Round(float64(nano) / float64(tokens) * 1e6))
	if per >= 1_000_000_000 {
		return usd(per)
	}
	return rate(per)
}

// rate is nano USD at the precision vendors publish: three decimals, four
// under ten cents, two at least.
func rate(nano int64) string {
	decimals := 3
	if nano < 100_000_000 {
		decimals = 4
	}
	s := strconv.FormatFloat(float64(nano)/1e9, 'f', decimals, 64)
	for strings.HasSuffix(s, "0") && len(s)-strings.Index(s, ".") > 3 {
		s = s[:len(s)-1]
	}
	return "$" + s
}

// count is a token count: "950", "495k", "1.48M", "31.4M".
func count(n int64) string {
	switch {
	case n < 1000:
		return strconv.FormatInt(n, 10)
	case n < 999_500:
		return digits3(float64(n)/1e3) + "k"
	case n < 999_500_000:
		return digits3(float64(n)/1e6) + "M"
	}
	return digits3(float64(n)/1e9) + "B"
}

// digits3 is f, under 1000, in three significant digits.
func digits3(f float64) string {
	switch {
	case f < 9.995:
		return strconv.FormatFloat(f, 'f', 2, 64)
	case f < 99.95:
		return strconv.FormatFloat(f, 'f', 1, 64)
	}
	return strconv.FormatFloat(f, 'f', 0, 64)
}

// size is bytes for people, in the 1024 units the clone limit is set in.
func size(n int64) string {
	const kib, mib, gib = 1 << 10, 1 << 20, 1 << 30
	switch {
	case n < kib:
		return strconv.FormatInt(n, 10) + "\u00a0B"
	case n < mib:
		return strconv.FormatInt(n/kib, 10) + "\u00a0KiB"
	case n < gib:
		return strconv.FormatInt(n/mib, 10) + "\u00a0MiB"
	}
	return decimal(float64(n)/gib) + "\u00a0GiB"
}

// took is compact for short durations: "420ms", "6.4s", "74s", "4m 12s".
func took(d time.Duration) string {
	switch {
	case d < time.Second:
		return strconv.FormatInt(d.Milliseconds(), 10) + "ms"
	case d < 9950*time.Millisecond:
		return decimal(d.Seconds()) + "s"
	case d < 2*time.Minute:
		return strconv.Itoa(int(d.Round(time.Second)/time.Second)) + "s"
	case d < 10*time.Minute && d%time.Minute >= time.Second:
		return fmt.Sprintf("%dm %ds", int(d/time.Minute), int(d%time.Minute/time.Second))
	}
	return compact(d)
}

// medianOf is the median of the rounds, the lower middle of an even count as
// the store takes it; nil for none.
func medianOf(rounds map[store.RepoRef]time.Duration) *time.Duration {
	if len(rounds) == 0 {
		return nil
	}
	all := make([]time.Duration, 0, len(rounds))
	for _, d := range rounds {
		all = append(all, d)
	}
	slices.Sort(all)
	return &all[(len(all)-1)/2]
}
