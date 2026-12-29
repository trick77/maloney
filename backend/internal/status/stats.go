package status

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// The statistics views: per enabled team the store's figures over the last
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
)

var (
	fewReported = fmt.Sprintf("fewer than %d reported findings", minReported)
	fewCalls    = fmt.Sprintf("fewer than %d calls", minTimed)
	fewFetches  = fmt.Sprintf("fewer than %d fetches", minFetches)
	fewScanDays = fmt.Sprintf("fewer than %d scan days", minChartDays)
	fewDays     = fmt.Sprintf("No chart before %d scan days.", minChartDays)
)

// ListRate is a model's list rate, each lane in nano USD per million tokens.
type ListRate struct {
	Input, CacheRead, CacheWrite, Output int64
}

// vendorRates is the default Deps.Rates: llmwire's embedded price table. A
// profile that does not price all four lanes has no rate.
func vendorRates(profile string) (ListRate, bool) {
	p, err := llmwire.Default().Lookup(profile)
	if err != nil || p.Cost == nil {
		return ListRate{}, false
	}
	c := p.Cost
	if c.Input == nil || c.CacheRead == nil || c.CacheWrite == nil || c.Output == nil {
		return ListRate{}, false
	}
	return ListRate{Input: int64(*c.Input), CacheRead: int64(*c.CacheRead), CacheWrite: int64(*c.CacheWrite),
		Output: int64(*c.Output)}, true
}

// period is the statistics window at now: the local midnight PeriodDays-1
// days ago (time.Date, so a DST change moves no midnight).
func period(now time.Time) store.StatsWindow {
	y, m, dd := now.Date()
	since := time.Date(y, m, dd-(PeriodDays-1), 0, 0, 0, 0, now.Location())
	return store.StatsWindow{Since: since, SinceDay: since.Format(time.DateOnly)}
}

// --- view model ---------------------------------------------------------------

// statsView is a statistics tab; T is its figures of one team.
type statsView[T any] struct {
	frame
	Period cell
	Teams  []statsTeam[T]
}

// statsTeam is a team's section: the head as teamView has it, the figures.
type statsTeam[T any] struct {
	Slug, Model, Language string
	Scanning, Disabled    bool
	Stats                 T
}

// tile is one figure; NA is a withheld one, Note then says why. Meter is the
// width of its ratio bar, "" for none.
type tile struct {
	Label, Title    string
	Value, Of, Note string
	NA              bool
	Meter           string
}

// bar is a row of a ranking: Width is its length, "" for none.
type bar struct {
	Label, Title        string
	Value, Share, Width string
	Code                bool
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
	PRs         []tile
	PRStates    split
	Open        []tile
	Ages        []bar
	Fixed       []tile
	List        listView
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
	Models    []modelView
	Repos     []repoCostView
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

// slot is a day's column; BarY is "" for a day without a bar.
type slot struct {
	Title      string
	X, W       string
	BarX, BarW string
	BarY       string
}

type modelView struct {
	Profile        string
	Calls, Tokens  string
	Cost, Unpriced string
	Effective      string
	List           []rateView
}

type rateView struct {
	Label, Text, Title string
	NA                 bool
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
}

// statsPage serves one statistics tab: figures reads a team's.
func statsPage[T any](d Deps, name string, figures func(context.Context, Deps, *config.Team, time.Time) (T, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		now := d.Now()
		since := period(now)
		v := statsView[T]{frame: d.frame(name, now),
			Period: cell{Text: fmt.Sprintf("Last %d days.", PeriodDays), Title: since.SinceDay + " to " + now.Format(time.DateOnly)}}
		for _, t := range d.Teams {
			f, err := figures(r.Context(), d, t, now)
			if err != nil {
				httpx.ServerError(w, r, err, "status unavailable")
				return
			}
			v.Teams = append(v.Teams, statsTeam[T]{Slug: t.Slug, Model: t.Model, Language: language(t.Language),
				Scanning: t.SecurityScan, Stats: f})
		}
		render(w, r, name+".html", v)
	}
}

// --- findings -----------------------------------------------------------------

func findingsOf(ctx context.Context, d Deps, t *config.Team, now time.Time) (findingsStats, error) {
	w := period(now)
	f, err := store.FindingStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return findingsStats{}, err
	}
	p, err := store.PRStats(ctx, d.DB, t.Slug, w, now)
	if err != nil {
		return findingsStats{}, err
	}
	l, err := store.LifecycleStats(ctx, d.DB, t.Slug, w, now)
	if err != nil {
		return findingsStats{}, err
	}
	list, err := listOf(ctx, d, t, now)
	if err != nil {
		return findingsStats{}, err
	}
	v := findingsStats{List: list}
	v.funnel(f)
	v.critical(f)
	v.reportPRs(p, now)
	v.lifecycle(l)
	return v, nil
}

// lifecycle is what is open now, by age, and what was fixed in the period.
func (v *findingsStats) lifecycle(l store.LifecycleFigures) {
	critical, notCritical, most := 0, 0, 0
	for _, b := range l.Open {
		critical += b.Critical
		notCritical += b.NotCritical
		most = max(most, b.Critical+b.NotCritical)
	}
	v.Open = []tile{{Label: "Critical", Title: "open now, whatever their age", Value: strconv.Itoa(critical)},
		{Label: "Not critical", Title: "open now, whatever their age; not reported", Value: strconv.Itoa(notCritical)}}
	for _, b := range l.Open {
		from, to := int(b.From/(24*time.Hour)), int(b.To/(24*time.Hour))
		label := fmt.Sprintf("%d to %d days", from, to)
		switch {
		case b.From == 0:
			label = fmt.Sprintf("under %d days", to)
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

func (v *findingsStats) funnel(f store.FindingFigures) {
	total, most := 0, 0
	for _, s := range statusCounts {
		total += f.ByStatus[s.status]
		most = max(most, f.ByStatus[s.status])
	}
	muted := tile{Label: "Muted", Title: "findings reported in the period and marked a false positive since"}
	if f.Reported >= minReported {
		muted.Value = percent(f.ReportedMuted, f.Reported)
		muted.Note = fmt.Sprintf("%d of %d reported", f.ReportedMuted, f.Reported)
	} else {
		muted = muted.withheld(fewReported)
	}
	v.Funnel = []tile{{Label: "Findings created", Title: "every finding the model raised", Value: strconv.Itoa(total)}, muted}
	for _, s := range statusCounts {
		n := f.ByStatus[s.status]
		v.Statuses = append(v.Statuses, bar{Label: s.label, Title: s.title, Value: strconv.Itoa(n), Width: width(n, most)})
	}
}

func (v *findingsStats) critical(f store.FindingFigures) {
	if f.Reported < minReported {
		v.Critical = []tile{tile{Label: "Categories"}.withheld(fewReported)}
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
		b := bar{Label: "unknown", Value: strconv.Itoa(c.N), Width: width(c.N, f.Categories[0].N)}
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

func costOf(ctx context.Context, d Deps, t *config.Team, now time.Time) (costStats, error) {
	w := period(now)
	c, err := store.CostStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, err
	}
	f, err := store.FindingStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, err
	}
	tokens, err := store.TokenStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, err
	}
	models, err := store.ModelCosts(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, err
	}
	repos, err := store.RepoCosts(ctx, d.DB, t.Slug, w)
	if err != nil {
		return costStats{}, err
	}
	var v costStats
	v.cost(c, f)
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
	rates := d.Rates
	if rates == nil {
		rates = vendorRates
	}
	for _, m := range models {
		v.Models = append(v.Models, modelRow(m, rates))
	}
	for _, r := range repos {
		v.Repos = append(v.Repos, repoCostRow(r, c.NanoUSD))
	}
	return v, nil
}

func (v *costStats) cost(c store.CostFigures, f store.FindingFigures) {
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
	switch {
	case f.Reported < minReported:
		per = per.withheld(fewReported)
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
	v.Cost = append(v.Cost, per, scans, average, highest)

	v.Kinds = splitOf("Cost by call kind", func(n int64, _ int) string { return usd(n) }, []part{
		{label: "profile", title: "the call that profiles a repository before its scan", n: c.ByKind[store.CallProfile],
			unpriced: c.UnpricedByKind[store.CallProfile]},
		{label: "scan", n: c.ByKind[store.CallScan], unpriced: c.UnpricedByKind[store.CallScan]},
		{label: "judge", title: "every judge round", n: c.ByKind[store.CallJudge], unpriced: c.UnpricedByKind[store.CallJudge]},
	})
}

// dayTiles are the average and the highest of the scan days, oldest first: of
// equal days the earliest is the highest. A day without a priced call counts
// for the average, never as the highest.
func dayTiles(days []store.DayCost) (average, highest tile) {
	average = tile{Label: "Average day", Title: "cost of the scan days in the period / scan days"}
	highest = tile{Label: "Highest day", Title: "the scan day in the period that cost most"}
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
	average.Note = notes(unpricedNote(unpriced), fmt.Sprintf("%d scan days", len(days)))
	highest.Value, highest.Note = usd(top.NanoUSD), "on "+shortDay(top.Day)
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
		{label: "input, uncached", title: "input tokens billed at the full input rate", n: t.InputUncached},
		{label: "cache read", title: "input tokens served from the cache", n: t.CacheRead},
		{label: "cache write", title: "input tokens written to the cache", n: t.CacheWrite},
		{label: "output", title: "output tokens, reasoning included", n: t.Output},
	})
	v.Reasoning = count(t.Reasoning)
	if n := t.Input - t.InputUncached - t.CacheRead - t.CacheWrite; n > 0 {
		v.Unsplit = count(n)
	}
}

func modelRow(m store.ModelCost, rates func(string) (ListRate, bool)) modelView {
	v := modelView{Profile: m.Profile, Calls: strconv.Itoa(m.Calls), Tokens: count(m.Tokens), Effective: dash}
	v.Cost, v.Unpriced = priced(m.NanoUSD, m.Calls, m.UnpricedCalls)
	if m.PricedTokens > 0 {
		v.Effective = effective(m.NanoUSD, m.PricedTokens)
	}
	r, ok := rates(m.Profile)
	if m.Profile == "" {
		v.Profile, ok = "unknown", false
	}
	for _, lane := range []struct {
		label string
		nano  int64
	}{{"input", r.Input}, {"cache read", r.CacheRead}, {"cache write", r.CacheWrite}, {"output", r.Output}} {
		c := rateView{Label: "list rate, " + lane.label, Text: dash, Title: "no list rate known for this model", NA: true}
		if ok {
			c.Text, c.Title, c.NA = rate(lane.nano), "the vendor's published pay-as-you-go rate; the gateway may bill differently", false
		}
		v.List = append(v.List, c)
	}
	return v
}

func repoCostRow(r store.RepoCost, total int64) repoCostView {
	v := repoCostView{Project: r.Project, Repo: r.Repo, Cost: cell{Text: dash, Title: noPriced},
		Last: cell{Text: dash, Title: "no priced call in its newest scan"}, Share: dash,
		CostUnpriced: unpricedNote(r.UnpricedCalls), LastUnpriced: unpricedNote(r.LastScanUnpricedCalls)}
	if r.NanoUSD > 0 {
		v.Cost = cell{Text: usd(r.NanoUSD)}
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
	// A fifth of headroom: the limit's label stands above its line.
	full := float64(max(top, 1)) * 1.2
	y := func(nano int64) string { return attr(100 - 100*float64(nano)/full) }

	date := func(i int) string { return since.AddDate(0, 0, i).Format(time.DateOnly) }
	v := &chartView{First: shortDay(date(0)), Middle: shortDay(date(PeriodDays / 2)), Last: shortDay(date(PeriodDays - 1))}
	v.Aria = "Cost per scan day, " + date(0) + " to " + date(PeriodDays-1) + "; figures in the list below"
	step := tickStep(top)
	for n := int64(0); n <= top; n += step {
		v.Ticks = append(v.Ticks, tick{Y: y(n), Text: strings.TrimSuffix(usd(n), ".00")})
	}
	const slotWidth, barShare = 100.0 / PeriodDays, 0.72
	for i := range PeriodDays {
		x := float64(i) * slotWidth
		s := slot{X: attr(x), W: attr(slotWidth), Title: shortDay(date(i)) + " no scan day"}
		if d, ok := by[date(i)]; ok {
			text, unpriced := priced(d.NanoUSD, d.Calls, d.UnpricedCalls)
			s.Title = strings.TrimSpace(shortDay(d.Day) + " " + text + " " + unpriced)
			if d.NanoUSD > 0 {
				s.BarX, s.BarW, s.BarY = attr(x+slotWidth*(1-barShare)/2), attr(slotWidth*barShare), y(d.NanoUSD)
			}
		}
		v.Slots = append(v.Slots, s)
	}
	if limit > 0 {
		v.LimitY, v.Limit = y(limit), "limit "+usd(limit)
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

func operationsOf(ctx context.Context, d Deps, t *config.Team, now time.Time) (operationsStats, error) {
	w := period(now)
	c, err := store.CoverageStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return operationsStats{}, err
	}
	scanned, err := store.RepoStatuses(ctx, d.DB, t.Slug)
	if err != nil {
		return operationsStats{}, err
	}
	calls, err := store.CallStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return operationsStats{}, err
	}
	forge, err := store.ForgeStats(ctx, d.DB, t.Slug, w)
	if err != nil {
		return operationsStats{}, err
	}
	known := knownRepos{listed: true, through: map[store.RepoRef]bool{}}
	for _, rs := range scanned {
		st := rs.LastScan.Status
		known.through[repoKey(rs.Project, rs.Repo)] = st == store.ScanTooLarge || st == store.ScanAbandoned
	}
	for _, ref := range c.EverCompleted {
		known.through[repoKey(ref.Project, ref.Repo)] = true
	}
	if d.Repos != nil {
		refs := d.Repos(t.Slug)
		known.listed = refs != nil
		for _, ref := range refs {
			if k := repoKey(ref.Project, ref.Repo); !known.through[k] {
				known.through[k] = false
			}
		}
	}
	var v operationsStats
	v.coverage(c, known)
	v.model(calls)
	v.forge(forge)
	return v, nil
}

// knownRepos are a team's repos, scanned or listed. through says that the
// first round is over for one: it has a completed scan, or its newest scan
// ended without one (too large, abandoned). listed is false until the team's
// list is loaded: more repos may exist then.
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
		repos.Value, repos.Note = strconv.Itoa(len(done)), noList
	case n > 0:
		repos.Value, repos.Of = strconv.Itoa(len(done)), fmt.Sprintf(" of %d", n)
		repos.Meter = attr(100 * float64(len(done)) / float64(n))
	default:
		repos = repos.withheld("no repository known yet")
	}

	round := tile{Label: "Days per round", Title: "median time between a repository's two newest completed scans"}
	finished := len(known.through) > 0
	for _, through := range known.through {
		finished = finished && through
	}
	switch rounds := medianOf(c.Rounds); {
	case !known.listed:
		round = round.withheld(noList)
	case !finished:
		round = round.withheld("first round not finished")
	case rounds == nil:
		round = round.withheld("no second round yet")
	default:
		round.Value = decimal(rounds.Hours() / 24)
	}

	skipped := tile{Label: "Files skipped", Title: "of the files of the scans ended in the period"}
	if c.FilesTotal > 0 {
		skipped.Value = percent(c.FilesSkipped, c.FilesTotal)
		skipped.Note = fmt.Sprintf("%d of %d files", c.FilesSkipped, c.FilesTotal)
	} else {
		skipped = skipped.withheld("no files in ended scans")
	}
	v.Coverage = []tile{repos, round, skipped}
	v.Ended = []bar{
		{Label: "too large", Title: "over the clone size limit", Value: strconv.Itoa(c.TooLarge)},
		{Label: "abandoned", Title: "given up: head moved, too many failures, repository or branch gone", Value: strconv.Itoa(c.Abandoned)},
		{Label: "chunk limit", Title: "completed at the chunk limit, files left unread", Value: strconv.Itoa(c.ChunkLimit)},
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
			v.Outcomes = append(v.Outcomes, bar{Label: p.label, Title: p.title, Value: strconv.FormatInt(p.n, 10),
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
	return tile{Label: t.Label, Title: t.Title, Value: dash, Note: reason, NA: true}
}

// part is a part of a whole before it is laid out; unpriced are the calls a
// cost lacks.
type part struct {
	label, title string
	n            int64
	unpriced     int
}

// splitOf lays the parts out over their sum, a colour each in their order;
// text prints a part's figure (strconv.FormatInt's signature, base 10). A
// part of unpriced calls alone has a dash.
func splitOf(what string, text func(int64, int) string, parts []part) split {
	var total, before int64
	for _, p := range parts {
		total += p.n
	}
	var v split
	said := make([]string, 0, len(parts))
	for i, p := range parts {
		s := segment{Class: "k" + strconv.Itoa(i+1), Label: p.label, Title: p.title, Value: text(p.n, 10),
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
			s.Title, s.Width = figure+", "+s.Share, width(p.n, total)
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
		return "0\u00a0%"
	case p < 0.05:
		return "<\u00a00.1\u00a0%"
	case p < 9.95:
		return strconv.FormatFloat(p, 'f', 1, 64) + "\u00a0%"
	}
	return strconv.FormatFloat(p, 'f', 0, 64) + "\u00a0%"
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

// shortDay is a scan day without its year.
func shortDay(day string) string {
	if _, md, ok := strings.Cut(day, "-"); ok {
		return md
	}
	return day
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
