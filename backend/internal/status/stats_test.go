package status

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/store"
)

// statsDeps is alpha alone, beside a disabled team.
func statsDeps(t *testing.T) (Deps, seeder) {
	d := deps(t, []*config.Team{alpha()}, map[string]string{"off": "model: unknown"})
	return d, seeder{t: t, db: d.DB}
}

// page is the tab's body with its non-breaking spaces plain.
func page(t *testing.T, d Deps, path string) string {
	t.Helper()
	res, body := get(t, Routes(d), path)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", path, res.StatusCode, body)
	}
	return strings.ReplaceAll(body, "\u00a0", " ")
}

func wantAll(t *testing.T, body string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %s", w)
		}
	}
}

// tileOf is a tile's markup from its label on.
func tileOf(label, value string) string {
	return "<dt>" + label + "</dt><dd class=\"v\">" + value + "</dd>"
}

// naTile is a withheld one with its reason.
func naTile(label, reason string) string {
	return tileOf(label, "–") + `<dd class="n">` + reason + `</dd>`
}

// meterOf is a bar's markup, "" for an empty one.
func meterOf(width string) string {
	if width != "" {
		width = `<rect width="` + width + `" height="100%"/>`
	}
	return `<svg class="meter" aria-hidden="true" focusable="false">` + width + `</svg>`
}

func TestPeriod(t *testing.T) {
	zurich, err := time.LoadLocation("Europe/Zurich")
	if err != nil {
		t.Fatal(err)
	}
	// Over the end of summer time, already the 11th at home.
	w := period(time.Date(2026, 11, 10, 23, 30, 0, 0, time.UTC).In(zurich))
	if want := time.Date(2026, 10, 12, 22, 0, 0, 0, time.UTC); !w.Since.Equal(want) || w.SinceDay != "2026-10-13" {
		t.Errorf("period = %v, %s; want %v, 2026-10-13", w.Since.UTC(), w.SinceDay, want)
	}
}

func TestTabs(t *testing.T) {
	d, _ := statsDeps(t)
	seedAlpha(t, &d)
	for _, tab := range []struct{ path, link string }{
		{"/", `<a href="./?team=alpha" aria-current="page">Scans</a>`},
		{"/findings", `<a href="findings?team=alpha" aria-current="page">Findings</a>`},
		{"/operations", `<a href="operations?team=alpha" aria-current="page">Operations</a>`},
		{"/cost", `<a href="cost?team=alpha" aria-current="page">Cost</a>`},
	} {
		body := page(t, d, tab.path+"?team=alpha")
		wantAll(t, body, `<nav class="nav" aria-label="Views">`, tab.link, "<h1>alpha</h1>")
		if n := strings.Count(body, `" aria-current="page">`); n != 1 {
			t.Errorf("%s: %d current tabs, want 1", tab.path, n)
		}
		at := -1
		for _, href := range []string{"./", "findings", "operations", "cost"} {
			i := strings.Index(body, `<a href="`+href+`?team=alpha"`)
			if i <= at {
				t.Errorf("%s: no link to %s, or out of order", tab.path, href)
			}
			at = i
		}
		scans := tab.path == "/"
		if strings.Contains(body, "<h2>Daily runs</h2>") != scans || strings.Contains(body, "<h2>Repositories</h2>") != scans {
			t.Errorf("%s: daily runs and repositories belong on Scans only", tab.path)
		}
		if n := strings.Count(body, "the last 30 days, Nov 15 to Dec 14"); (n == 1) == scans {
			t.Errorf("%s: period said %d times", tab.path, n)
		}
		// Said where it is true: the Findings tab shows the texts, Operations
		// has nothing to do with them.
		if counts := strings.Contains(body, "Counts only"); counts != (scans || tab.path == "/cost") {
			t.Errorf("%s: counts only = %v", tab.path, counts)
		}
	}
}

func TestFindingsTab(t *testing.T) {
	d, s := statsDeps(t)
	day := 24 * time.Hour
	before := t0.Add(-40 * day)
	in := t0.Add(-5 * day)
	for i, c := range []string{"injection", "ssrf", "xss", "auth_bypass", "path_traversal", "crypto_misuse"} {
		s.reported("alpha", "P", "r", c, store.FindingCritical, 7-i, in, in)
	}
	s.reported("alpha", "P", "r", "data_exposure", store.FindingCritical, 1, in, time.Time{})
	s.reported("alpha", "P", "r", "xss", store.FindingMuted, 2, in, in)
	s.reported("alpha", "P", "r", "xss", store.FindingRepeat, 4, in, time.Time{})
	// Created before the period, reported in it: in the muted rate only.
	s.reported("alpha", "P", "r", "xss", store.FindingMuted, 1, before, in)
	// Reported before it: in none.
	s.reported("alpha", "P", "r", "xss", store.FindingCritical, 9, before, before)

	s.prRun("alpha", "P", "r1", 1, t0.Add(-10*day), prStep{store.PRDeclined, t0.Add(-9 * day)},
		prStep{store.PROpen, t0.Add(-8 * day)}, prStep{store.PRMerged, t0.Add(-5 * day)})
	s.prRun("alpha", "P", "r2", 2, t0.Add(-4*day), prStep{store.PRMerged, t0.Add(-2 * day)})
	s.prRun("alpha", "P", "r3", 3, t0.Add(-3*day), prStep{store.PRDeclined, t0.Add(-3*day + 3*time.Hour)})
	s.prRun("alpha", "P", "r4", 4, t0.Add(-12*day))
	s.prRun("alpha", "P", "r5", 5, before, prStep{store.PRMerged, before.Add(day)})

	body := page(t, d, "/findings?team=alpha")
	wantAll(t, body,
		tileOf("Findings created", "34"),
		// 3 of 30: 27 critical and 3 muted ones reported in the period
		tileOf("Muted", "10%")+`<dd class="n">3 of 30 reported</dd>`,
		tileOf("Risk accepted", "0%")+`<dd class="n">0 of 30 reported</dd>`,
		`<span class="l">Critical</span>`+meterOf("100.00%")+`<b>28</b>`,
		meterOf("14.29%")+`<b>4</b>`,
		`<span class="l">Unjudged</span>`+meterOf("")+`<b>0</b>`,
		tileOf("Critical", "28"), tileOf("Categories", "7"),
		`<span class="l code">injection</span>`, `<span class="l code">path_traversal</span>`, "3 more in 2 other categories.",
		tileOf("Median time to close", "2d"), tileOf("Oldest open", "12d"), tileOf("Reopens", "1"),
		`aria-label="Report PRs by state: merged 2, declined 1, open now 1"`,
		`Merged</span><b>2<span class="of">50%</span></b>`, `<rect class="k2" x="50.00%" width="25.00%" height="100%">`)
	if figures, _ := cutAt(t, body); strings.Contains(figures, "crypto_misuse") {
		t.Error("a sixth category is named")
	}
	order := []int{}
	for _, c := range statusCounts {
		order = append(order, strings.Index(body, `<span class="l">`+capital(c.label)+`</span><svg class="meter" aria-hidden="true" focusable="false">`))
	}
	if order[0] < 0 || !slices.IsSorted(order) {
		t.Errorf("statuses out of order: %v", order)
	}
}

// seedCosts spends $3 over eight scan days, $0.60 of it on a second model, and
// makes one call that never answered.
func seedCosts(s seeder, team string) {
	for i := range 8 {
		at := t0.AddDate(0, 0, -i)
		day := at.Format(time.DateOnly)
		s.day(team, day, at, store.DayBudgetSpent, at)
		c := callSpec{team: team, project: "PAY", repo: "api", day: day, kind: store.CallScan, profile: "listed",
			nano: nano(0.3), tokens: [5]int64{50_000, 40_000, 10_000, 20_000, 5_000}}
		if i >= 6 {
			c.repo, c.kind = "web", store.CallJudge
		}
		s.callAt(at, c)
	}
	at := t0.AddDate(0, 0, -1)
	last := s.completed(team, "PAY", "web", "", 10, 0, at)
	s.callAt(at, callSpec{team: team, project: "PAY", repo: "web", day: "2026-12-13", scan: last, kind: store.CallProfile,
		profile: "unlisted", nano: nano(0.6), tokens: [5]int64{100_000, 0, 0, 100_000, 0}})
	s.callAt(at, callSpec{team: team, project: "PAY", repo: "web", day: "2026-12-13", kind: store.CallScan,
		outcome: llm.OutcomeTimedOut})
}

func TestCostTab(t *testing.T) {
	d, s := statsDeps(t)
	seedCosts(s, "alpha")
	s.reported("alpha", "PAY", "api", "xss", store.FindingCritical, 12, t0, t0)
	body := page(t, d, "/cost?team=alpha")
	wantAll(t, body,
		`<p>At least <b>$3.00</b> in the last 30 days, Nov 15 to Dec 14: <b>$0.38</b> on an average day.</p>`,
		tileOf("Total", "$3.00")+`<dd class="n">&#43; 1 unpriced</dd>`,
		tileOf("Per critical finding", "$0.25")+`<dd class="n">&#43; 1 unpriced, 12 critical</dd>`,
		tileOf("Per completed scan", "$3.00")+`<dd class="n">&#43; 1 unpriced, 1 scan</dd>`,
		tileOf("Average day", "$0.38")+`<dd class="n">&#43; 1 unpriced, 8 daily runs</dd>`,
		tileOf("Highest day", "$0.90")+`<dd class="n">On Dec 13</dd>`,
		`aria-label="Cost by call kind: scan $1.80 &#43; 1 unpriced, judge $0.60, profile $0.60, fix $0.00"`,
		`Profile</span><b>$0.60<span class="of">20%</span></b>`,
		`Scan</span><b>$1.80<span class="of">60%</span><span class="un">&#43; 1 unpriced</span></b>`,
		`Judge</span><b>$0.60<span class="of">20%</span></b>`,
		// the chart: the day of the peak, of an empty slot, the limit's line and label
		`<title>Dec 13 $0.90 &#43; 1 unpriced</title>`, `<title>Dec 1 no run</title>`,
		`<line class="ref" x1="0" x2="100%" y1="0.00%" y2="0.00%"/>`, `>$2.50 per day</text>`,
		`x="96.90%" y="88.00%" width="2.87%" height="12.00%" rx="2"`,
		`<span class="l">Dec 14</span><span>$0.30</span>`,
		// tokens
		tileOf("Effective per 1M tokens", "$2.59"), tileOf("Tokens", "1.16M"), tileOf("Cache hit rate", "36%"),
		`Input, uncached</span><b>500k`, `Cache read</span><b>320k`, `Cache write</span><b>80.0k`, `Output</span><b>260k`,
		`Of which reasoning</span><b>40.0k</b>`,
		// repositories, all in one project
		`<p>All in Bitbucket project <span class="code">PAY</span>.</p>`,
		`<span class="name">api</span></th>`, `data-label="Cost">$1.80</td>`, `<span>60%</span>`,
		`<span class="name">web</span></th>`, `data-label="Cost">$1.20<span class="un">&#43; 1 unpriced</span></td>`,
		`data-label="Last scan">$0.60</td>`, `<span>40%</span>`+meterOf("40.00%"))
	if n := strings.Count(body, `<rect class="hit"`); n != PeriodDays {
		t.Errorf("%d slots, want %d", n, PeriodDays)
	}
	if strings.Contains(body, "No chart before") {
		t.Error("a chart and the reason for none")
	}

	// A second project: each repository names its own.
	s.callAt(t0, callSpec{team: "alpha", project: "OPS", repo: "infra", day: "2026-12-14", kind: store.CallScan, profile: "m",
		nano: nano(0.1)})
	body = page(t, d, "/cost?team=alpha")
	wantAll(t, body, `<span class="name">infra</span><span class="l2 code">OPS</span>`, `<span class="name">api</span><span class="l2 code">PAY</span>`)
	if strings.Contains(body, "All in Bitbucket project") {
		t.Error("two projects called one")
	}
}

// The sentence counts the days that reached the limit.
func TestCostLedeSaysTheLimitReached(t *testing.T) {
	d, s := statsDeps(t)
	for i, usd := range []float64{2.5, 2.6, 2.4, 1, 1, 1, 1} {
		at := t0.AddDate(0, 0, -i)
		day := at.Format(time.DateOnly)
		s.day("alpha", day, at, store.DayBudgetSpent, at)
		s.callAt(at, callSpec{team: "alpha", project: "PAY", repo: "api", day: day, kind: store.CallScan, profile: "m", nano: nano(usd)})
	}
	body := page(t, d, "/cost?team=alpha")
	wantAll(t, body, `<p><b>$11.50</b> in the last 30 days`, "Two days reached the $2.50 limit.")
	if n := strings.Count(body, `class="bar over"`); n != 2 {
		t.Errorf("%d bars over the limit, want 2", n)
	}
}

// A repository's newest scan with an unpriced call is a floor; without a
// priced one its figures, and those of a call kind, are a dash beside the
// note.
func TestUnpricedRepositories(t *testing.T) {
	d, s := statsDeps(t)
	for repo, costs := range map[string][]*int64{"mixed": {nano(0.5), nil, nil}, "none": {nil}} {
		id := s.completed("alpha", "PAY", repo, "", 10, 0, t0)
		for _, c := range costs {
			kind := store.CallScan
			if repo == "none" {
				kind = store.CallProfile
			}
			s.callAt(t0, callSpec{team: "alpha", project: "PAY", repo: repo, day: "2026-12-14", scan: id, kind: kind,
				profile: "listed", nano: c})
		}
	}
	wantAll(t, page(t, d, "/cost?team=alpha"),
		`data-label="Cost">$0.50<span class="un">&#43; 2 unpriced</span></td>`,
		`data-label="Last scan">$0.50<span class="un">&#43; 2 unpriced</span></td>`,
		`data-label="Cost" title="No priced call">–<span class="un">&#43; 1 unpriced</span></td>`,
		`data-label="Last scan" title="No priced call in its newest scan">–<span class="un">&#43; 1 unpriced</span></td>`,
		`Profile</span><b>–<span class="of"></span><span class="un">&#43; 1 unpriced</span></b>`,
		`Judge</span><b>$0.00<span class="of">0%</span></b>`)
}

// The repository rows sum to the total.
func TestCostRowsSumToTotal(t *testing.T) {
	d, s := statsDeps(t)
	seedCosts(s, "alpha")
	w := period(t0)
	total, err := store.CostStats(t.Context(), d.DB, "alpha", w)
	if err != nil {
		t.Fatal(err)
	}
	v, _, err := costOf(t.Context(), d, d.Teams[0], t0)
	if err != nil {
		t.Fatal(err)
	}
	cents := func(s string) (n int64) {
		if s == dash {
			return 0
		}
		var usd, c int64
		if _, err := fmt.Sscanf(s, "$%d.%d", &usd, &c); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		return usd*100 + c
	}
	var repos int64
	for _, r := range v.Repos {
		repos += cents(r.Cost.Text)
	}
	if want := total.NanoUSD / 10_000_000; repos != want || want != 300 {
		t.Errorf("cents: repos %d, total %d; want 300 each", repos, want)
	}
}

// Amounts that round to a cent less than their sum one by one.
func TestCostPartsAddUp(t *testing.T) {
	d, s := statsDeps(t)
	for i, kind := range []string{store.CallScan, store.CallJudge, store.CallProfile, store.CallFix} {
		s.callAt(t0, callSpec{team: "alpha", project: "PAY", repo: fmt.Sprintf("repo%d", i), day: "2026-12-14", kind: kind, profile: "m", nano: nano(1.004)})
	}
	body := page(t, d, "/cost?team=alpha")
	wantAll(t, body, tileOf("Total", "$4.02"), `Scan</span><b>$1.01<`, `Judge</span><b>$1.01<`, `Profile</span><b>$1.00<`,
		`title="The patch proposal for a critical finding"><span class="l sw k4">Fix</span><b>$1.00<`, `<rect class="k4" x="75.00%" width="25.00%"`)
	if a, b := strings.Count(body, `data-label="Cost">$1.01<`), strings.Count(body, `data-label="Cost">$1.00<`); a != 2 || b != 2 {
		t.Errorf("%d repositories at $1.01 and %d at $1.00, want 2 each", a, b)
	}
}

func TestOperationsTab(t *testing.T) {
	d, s := statsDeps(t)
	day := 24 * time.Hour
	s.completed("alpha", "PAY", "api", "", 100, 5, t0.Add(-10*day))
	s.completed("alpha", "PAY", "api", "", 100, 5, t0.Add(-2*day))
	s.completed("alpha", "PAY", "web", store.EndChunkLimit, 50, 10, t0.Add(-60*time.Hour))
	s.completed("alpha", "PAY", "web", store.EndChunkLimit, 50, 10, t0.Add(-1*day))
	// Completed before the period only.
	s.completed("alpha", "PAY", "old", "", 10, 0, t0.Add(-40*day))
	refs := []store.RepoRef{{Project: "pay", Repo: "API"}, {Project: "PAY", Repo: "web"}, {Project: "PAY", Repo: "old"}}
	d.Repos = func(string) []store.RepoRef { return refs }

	for i := range 40 {
		c := callSpec{team: "alpha", project: "PAY", repo: "api", day: "2026-12-14", kind: store.CallScan, profile: "listed",
			took: time.Duration(i+1) * 2 * time.Second}
		switch {
		case i < 5:
			c.kind, c.round = store.CallJudge, 1
		case i < 7:
			c.kind, c.round = store.CallJudge, 2
		case i < 10:
			c.outcome = llm.OutcomeTimedOut
		case i == 10:
			c.outcome = llm.OutcomeUnparseable
		}
		s.callAt(t0, c)
	}
	small, large := int64(5<<20), int64(3<<29)
	for i := range 18 {
		s.fetch("alpha", "api", store.FetchOK, time.Duration(i+1)*100*time.Millisecond, &small, t0)
	}
	s.fetch("alpha", "api", store.FetchTooLarge, 41*time.Second, &large, t0)
	s.fetch("alpha", "api", store.FetchFailed, 192*time.Second, nil, t0)
	for range 3 {
		s.forgeError("alpha", t0)
	}
	s.forgeError("alpha", t0.Add(-31*day))

	body := page(t, d, "/operations?team=alpha")
	wantAll(t, body,
		`<p><b>36 of 40</b> model calls came back ok in the last 30 days, Nov 15 to Dec 14.</p>`,
		tileOf("Repositories scanned", `2<span class="of"> of 3</span>`)+`<dd class="m">`+meterOf("66.67%"),
		// rounds of 8 and 1.5 days: the lower middle
		tileOf("Days per round", "1.5"),
		tileOf("Files skipped", "10%")+`<dd class="n">30 of 300 files</dd>`,
		`Too large</span><b>0</b>`, `Abandoned</span><b>0</b>`, `Chunk limit</span><b>2</b>`,
		tileOf("Calls ok", "90%")+`<dd class="n">36 of 40 calls</dd>`,
		tileOf("Call duration p50", "40s"), tileOf("Call duration p95", "76s"), tileOf("Judge rounds per chunk", "1.4"),
		`<span class="l">Timed out</span>`, `<b>3<span class="of">7.5%</span></b>`, `<b>1<span class="of">2.5%</span></b>`,
		tileOf("Fetch p50", "1.0s"), tileOf("Fetch p95", "41s"), tileOf("Largest clone", "1.5 GiB"),
		tileOf("Fetches", "20")+`<dd class="n">1 failed, 1 too large</dd>`, tileOf("API errors", "3"))

	// Repos that will not complete: counted as known, the round is over
	// without them.
	refs = append(refs, store.RepoRef{Project: "OPS", Repo: "monorepo"}, store.RepoRef{Project: "OPS", Repo: "broken"})
	s.tooLarge("alpha", "OPS", "monorepo", t0.Add(-time.Hour))
	s.ended("alpha", "OPS", "broken", "c", store.ScanAbandoned, store.EndTooManyFailures, t0.Add(-2*time.Hour), t0.Add(-time.Hour))
	wantAll(t, page(t, d, "/operations?team=alpha"), tileOf("Repositories scanned", `2<span class="of"> of 5</span>`),
		tileOf("Days per round", "1.5"), `Too large</span><b>1</b>`, `Abandoned</span><b>1</b>`)

	// A repo in its first scan: the first round goes on.
	refs = append(refs, store.RepoRef{Project: "OPS", Repo: "new"})
	s.running("alpha", "OPS", "new", "c", 10, 1, 0, t0.Add(-time.Hour), t0)
	wantAll(t, page(t, d, "/operations?team=alpha"), naTile("Days per round", "First round not finished"))
}

// Once a run has listed the team's repositories, one it gave up is in no
// figure of the coverage and in none of what is open now, on any page; its rows
// stay. Before that all count.
func TestFiguresLeaveOutRepositoriesGivenUp(t *testing.T) {
	d, s := statsDeps(t)
	day := 24 * time.Hour
	for _, ago := range []time.Duration{3 * day, day} {
		s.completed("alpha", "PAY", "api", "", 100, 5, t0.Add(-ago))
	}
	for _, ago := range []time.Duration{9 * day, 8 * day} {
		s.completed("alpha", "PAY", "gone", store.EndChunkLimit, 100, 45, t0.Add(-ago))
	}
	// Never read to its end, it would hold the first round open for good.
	s.running("alpha", "PAY", "left", "c", 10, 1, 0, t0.Add(-6*day), t0.Add(-6*day))
	s.reported("alpha", "PAY", "api", "xss", store.FindingNotCritical, 1, t0.Add(-2*day), time.Time{})
	s.reported("alpha", "PAY", "gone", "xss", store.FindingCritical, 2, t0.Add(-8*day), time.Time{})
	s.prRun("alpha", "PAY", "api", 1, t0.Add(-2*day))
	s.prRun("alpha", "PAY", "gone", 2, t0.Add(-8*day))
	var refs []store.RepoRef
	d.Repos = func(string) []store.RepoRef { return refs }

	const overview, scans, findings, operations = "/", "/?team=alpha", "/findings?team=alpha", "/operations?team=alpha"
	const two, none, note = `<span class="bad">2 critical findings</span> are open`,
		"No critical finding is open in a listed repository. <b>2</b> are open in 1 repository that is not in its team&#39;s latest list.",
		"Repository not in the team&#39;s latest list"
	for _, path := range []string{overview, scans, findings} {
		body := page(t, d, path)
		wantAll(t, body, two)
		if strings.Contains(body, "latest list") {
			t.Errorf("%s: findings left out before there is a list", path)
		}
	}
	wantAll(t, page(t, d, overview), "<b>2</b>in no report PR")
	body := page(t, d, findings)
	wantAll(t, body, tileOf("Critical", "2"), tileOf("Oldest open", "8d"), `open now 2"`)
	if strings.Contains(body, note) {
		t.Error("a repository called given up before there is a list")
	}
	wantAll(t, page(t, d, operations), tileOf("Repositories scanned", "2")+`<dd class="n">Repository list not loaded yet</dd>`,
		naTile("Days per round", "Repository list not loaded yet"),
		tileOf("Files skipped", "25%")+`<dd class="n">100 of 400 files</dd>`, `Chunk limit</span><b>2</b>`)

	refs = []store.RepoRef{{Project: "pay", Repo: "API"}}
	for _, path := range []string{overview, scans, findings} {
		wantAll(t, page(t, d, path), none)
	}
	wantAll(t, page(t, d, overview), `<td data-label="Critical open"><div><span class="na">None</span>`+
		`<span class="l2">2 in 1 repository not in the latest list</span></div></td>`)
	body = page(t, d, findings)
	wantAll(t, body, tileOf("Critical", "0"), tileOf("Not critical", "1"), tileOf("Oldest open", "2d"), `Open now</span><b>1<`,
		// found in the period, whoever holds the repository now
		tileOf("Findings created", "3"))
	if n := strings.Count(body, note); n != 2 {
		t.Errorf("%d listed findings say that their repository was given up, want 2", n)
	}
	body = page(t, d, operations)
	wantAll(t, body, tileOf("Repositories scanned", `1<span class="of"> of 1</span>`), tileOf("Days per round", "2.0"),
		tileOf("Files skipped", "5.0%")+`<dd class="n">10 of 200 files</dd>`, `Chunk limit</span><b>0</b>`,
		`<span class="name">gone</span>`)
}

// Per repo what its newest scan read and left out, and what no scan has read;
// a repo of before scanned_files says that it does not know.
func TestFilesByRepository(t *testing.T) {
	d, s := statsDeps(t)
	const path = "/operations?team=alpha"
	wantAll(t, page(t, d, path), `<p class="empty">No repository scanned yet.</p>`)

	s.completed("alpha", "PAY", "legacy", "", 40, 2, t0.Add(-time.Hour))
	ctx := t.Context()
	first, err := store.InsertScan(ctx, s.db, newScan("alpha", "PAY", "api", "c1", 5), t0)
	s.must(err)
	s.must(store.AdvanceCursor(ctx, s.db, first, store.Advance{Scanned: 3,
		Read: []store.ReadFile{{Path: "a.go", OID: "1"}, {Path: "b.go", OID: "1"}, {Path: "c.go", OID: "1"}}}, t0))
	s.must(store.EndScan(ctx, s.db, first, store.ScanCompleted, store.EndChunkLimit, t0))
	next := newScan("alpha", "PAY", "api", "c2", 3)
	next.FilesUnchanged, next.FilesClientUnread, next.Forget = 2, 1200, []string{"a.go"}
	second, err := store.InsertScan(ctx, s.db, next, t0)
	s.must(err)
	s.must(store.AdvanceCursor(ctx, s.db, second, store.Advance{Scanned: 1, Read: []store.ReadFile{{Path: "a.go", OID: "2"}}}, t0))
	// Found too large since: it says nothing about the files.
	s.tooLarge("alpha", "PAY", "api", t0)

	row := func(repo, read, unchanged, left, client string) string {
		return `<span class="name">` + repo + `</span></th>
      <td class="num" data-label="Read">` + read + `</td>
      <td class="num" data-label="Unchanged">` + unchanged + `</td>
      <td class="num" data-label="Not read yet"` + left + `</td>
      <td class="num" data-label="Client, left out">` + client + `</td>`
	}
	wantAll(t, page(t, d, path), `<p>All in Bitbucket project <span class="code">PAY</span>.</p>`,
		row("api", "1", "2", `>2<span class="of"> of 5</span>`, "1,200"),
		row("legacy", "38", "0", ` title="Not known until the next scan">–`, "0"))

	// Two projects: each row names its own.
	s.must(store.EndScan(ctx, s.db, second, store.ScanCompleted, "", t0))
	s.completed("alpha", "OPS", "tools", "", 3, 0, t0)
	wantAll(t, page(t, d, path), `<span class="name">api</span><span class="l2 code">PAY</span></th>`,
		`<span class="name">tools</span><span class="l2 code">OPS</span></th>`)
}

// Until the runner has listed the team's repos only the count is known.
func TestRepositoryListNotLoaded(t *testing.T) {
	d, s := statsDeps(t)
	s.completed("alpha", "PAY", "api", "", 10, 0, t0.AddDate(0, 0, -3))
	s.completed("alpha", "PAY", "api", "", 10, 0, t0.AddDate(0, 0, -1))
	var listed []store.RepoRef
	d.Repos = func(string) []store.RepoRef { return listed }

	const path = "/operations?team=alpha"
	body := page(t, d, path)
	wantAll(t, body, tileOf("Repositories scanned", "1")+`<dd class="n">Repository list not loaded yet</dd>`,
		naTile("Days per round", "Repository list not loaded yet"))
	if strings.Contains(body, `class="meter"`) {
		t.Error("a meter without a whole")
	}

	// Listed, and none held any more: nothing to count.
	listed = []store.RepoRef{}
	wantAll(t, page(t, d, path), naTile("Repositories scanned", "No repository to scan"),
		naTile("Days per round", "No repository to scan"))
	// No list to ask for: the scanned one is all there is.
	d.Repos = nil
	wantAll(t, page(t, d, path), tileOf("Repositories scanned", `1<span class="of"> of 1</span>`),
		tileOf("Days per round", "2.0"))
}

// Three days in: figures that need no volume show, the others give their
// reason.
func TestThinTeam(t *testing.T) {
	d, s := statsDeps(t)
	for i, day := range []string{"2026-12-14", "2026-12-13", "2026-12-12"} {
		at := t0.AddDate(0, 0, -i)
		s.day("alpha", day, at, store.DayBudgetSpent, at)
		s.callAt(at, callSpec{team: "alpha", project: "PAY", repo: "api", day: day, kind: store.CallScan, profile: "listed",
			nano: nano(0.5), tokens: [5]int64{1000, 0, 0, 0, 0}, took: time.Second})
	}
	s.fetch("alpha", "api", store.FetchOK, 420*time.Millisecond, nil, t0)
	s.reported("alpha", "PAY", "api", "ssrf", store.FindingCritical, 9, t0, t0)

	body := page(t, d, "/findings?team=alpha")
	wantAll(t, body, tileOf("Findings created", "9"), naTile("Muted", "Fewer than 10 reported findings"),
		naTile("Categories", "Fewer than 10 reported findings"), naTile("Median time to close", "None closed"),
		naTile("Oldest open", "None open"))
	if figures, _ := cutAt(t, body); strings.Contains(figures, "ssrf") {
		t.Error("categories ranked under the threshold")
	}
	body = page(t, d, "/cost?team=alpha")
	wantAll(t, body, tileOf("Total", "$1.50"), naTile("Per critical finding", "Fewer than 10 reported findings"),
		naTile("Per completed scan", "No completed scan"), naTile("Average day", "Fewer than 7 daily runs"),
		naTile("Highest day", "Fewer than 7 daily runs"), "No chart before 7 daily runs.",
		`<p><b>$1.50</b> in the last 30 days, Nov 15 to Dec 14.</p>`,
		`<span class="l">Dec 12</span><b>$0.50</b>`)
	if strings.Contains(body, `class="chart"`) {
		t.Error("a chart over 3 days")
	}
	wantAll(t, page(t, d, "/operations?team=alpha"), naTile("Call duration p50", "Fewer than 20 calls"),
		naTile("Call duration p95", "Fewer than 20 calls"), naTile("Judge rounds per chunk", "No judge call"),
		tileOf("Fetch p50", "420ms"), naTile("Fetch p95", "Fewer than 20 fetches"), naTile("Largest clone", "None measured"),
		"Every call came back ok.")
}

func TestTeamWithoutRows(t *testing.T) {
	d, _ := statsDeps(t)
	wantAll(t, page(t, d, "/?team=alpha"), "<p>No critical finding is open.</p>", "No repository scanned yet.", "No daily run yet.")
	wantAll(t, page(t, d, "/findings?team=alpha"), tileOf("Findings created", "0"), naTile("Muted", "Fewer than 10 reported findings"))
	wantAll(t, page(t, d, "/cost?team=alpha"), "<p>No priced model call in the last 30 days", naTile("Total", "No model call"),
		"No daily run in the period.", naTile("Average day", "Fewer than 7 daily runs"), naTile("Highest day", "Fewer than 7 daily runs"),
		naTile("Effective per 1M tokens", "No priced call"), naTile("Cache hit rate", "No input tokens"),
		`<p class="empty">No model call in the period.</p>`)
	wantAll(t, page(t, d, "/operations?team=alpha"), "<p>No model call in the last 30 days",
		naTile("Repositories scanned", "No repository to scan"),
		naTile("Calls ok", "No model call"), naTile("Fetch p50", "No fetch"), tileOf("Fetches", "0"))
	for _, path := range tabPaths {
		if body := page(t, d, path); strings.Contains(body, "NaN") || strings.Contains(body, "Inf") {
			t.Errorf("%s divides by zero", path)
		}
	}
}

func TestStatsStoreErrorIs500(t *testing.T) {
	d, _ := statsDeps(t)
	_ = d.DB.Close()
	for _, path := range tabPaths {
		if res, body := get(t, Routes(d), path); res.StatusCode != http.StatusInternalServerError || strings.Contains(body, "sql") {
			t.Errorf("GET %s, closed db: %d %s", path, res.StatusCode, body)
		}
	}
}

func TestFigures(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{percent(0, 7), "0%"}, {percent(1, 3000), "< 0.1%"}, {percent(995, 10_000), "10%"}, {percent(994, 10_000), "9.9%"},
		{percent(5, 5), "100%"},
		{count(999), "999"}, {count(9_996), "10.0k"}, {count(999_499), "999k"}, {count(999_500), "1.00M"}, {count(31_400_000), "31.4M"},
		{count(2_000_000_000), "2.00B"},
		{rate(3_600_000), "$0.0036"}, {rate(435_000_000), "$0.435"}, {rate(15_000_000_000), "$15.00"}, {rate(0), "$0.00"},
		{effective(1_960_400_000, 1_000_000), "$1.96"},
		{size(512), "512 B"}, {size(5 << 10), "5 KiB"}, {size(412 << 20), "412 MiB"}, {size(3 << 29), "1.5 GiB"},
		{took(0), "0ms"}, {took(6400 * time.Millisecond), "6.4s"}, {took(9960 * time.Millisecond), "10s"}, {took(74 * time.Second), "74s"},
		{took(252 * time.Second), "4m 12s"}, {took(3 * time.Minute), "3m"}, {took(90 * time.Minute), "1h 30m"},
	} {
		if got := strings.ReplaceAll(c.got, "\u00a0", " "); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestDayTiles(t *testing.T) {
	// Seven scan days, the first without a call.
	days := func(call store.DayCost) []store.DayCost {
		out := []store.DayCost{{Day: "2026-12-01"}}
		for i := 2; i <= 7; i++ {
			call.Day = fmt.Sprintf("2026-12-%02d", i)
			out = append(out, call)
		}
		return out
	}
	average, highest := dayTiles(days(store.DayCost{NanoUSD: 700_000_000, Calls: 1}))
	if average.Value != "$0.60" || average.Note != "7 daily runs" {
		t.Errorf("average = %+v", average)
	}
	if highest.Value != "$0.70" || highest.Note != "On Dec 2" {
		t.Errorf("highest of equal days = %+v, want the earliest", highest)
	}
	average, highest = dayTiles(days(store.DayCost{Calls: 2, UnpricedCalls: 2}))
	for _, v := range []tile{average, highest} {
		if !v.NA || v.Value != dash || v.Note != capital(noPriced) {
			t.Errorf("without a priced call = %+v", v)
		}
	}
}

// A day over the limit stays inside the plot, the limit's line below its top.
func TestChartOverLimit(t *testing.T) {
	v := chart([]store.DayCost{{Day: "2026-12-14", NanoUSD: 6_000_000_000, Calls: 1}}, period(t0).Since, 3_000_000_000)
	last := v.Slots[len(v.Slots)-1]
	if last.BarY != "0.00%" || last.BarH != "100.00%" || !last.Over || v.LimitY != "50.00%" || v.Limit != "$3.00 per day" {
		t.Errorf("bar %+v, limit at %s %q", last, v.LimitY, v.Limit)
	}
	if n := len(v.Ticks); n != 4 || v.Ticks[n-1].Text != "$6" {
		t.Errorf("ticks = %+v", v.Ticks)
	}
	if v.First != "Nov 15" || v.Last != "Dec 14" {
		t.Errorf("axis from %s to %s", v.First, v.Last)
	}
}
