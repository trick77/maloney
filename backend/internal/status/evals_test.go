package status

import (
	"fmt"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/scan"
)

// evalsDeps is a page without a team, a repository or a database to read.
func evalsDeps() Deps {
	return Deps{Version: "1.2.3", User: func(*http.Request) string { return "" }, LogoutPath: "/logout",
		Now: func() time.Time { panic("the page asked for the time") }}
}

func storedRuns(t *testing.T) []evals.StoredRun {
	t.Helper()
	runs, err := evals.StoredRuns()
	if err != nil {
		t.Fatal(err)
	}
	return runs
}

// textOf is what a reader sees of a piece of markup, its blanks collapsed.
func textOf(markup string) string {
	return strings.Join(strings.Fields(html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(markup, " "))), " ")
}

// parts cuts the page into the runs' table and the picked run.
func parts(t *testing.T, body string) (all, run string) {
	t.Helper()
	_, main, _ := strings.Cut(body, "</style>")
	all, run, ok := strings.Cut(main, `id="run"`)
	if !ok {
		t.Fatalf("no picked run: %s", main)
	}
	return all, run
}

// Every stored run opens, with the totals of its file, and is the one marked.
func TestEvals_everyRun(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	runs := storedRuns(t)
	for i, r := range runs {
		t.Run(r.ID, func(t *testing.T) {
			t.Parallel()
			res, body := get(t, Routes(d), "/evals?run="+r.ID)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("status %d", res.StatusCode)
			}
			checkHeaders(t, res, body, CSPForm, "'self'")
			all, run := parts(t, body)
			if n := strings.Count(all, `data-label="Tested"`); n != len(runs) {
				t.Errorf("%d rows for %d runs", n, len(runs))
			}
			row := all[strings.Index(all, `<tr class="sel">`):]
			row, _, _ = strings.Cut(row, "</tr>")
			if !strings.Contains(row, "run="+r.ID+`#run" aria-current="true"`) || strings.Count(all, "Shown below") != 1 {
				t.Errorf("marked is %s", textOf(row))
			}
			tt := r.Totals
			of := func(n, of int) string { return fmt.Sprintf(`%d<span class="of"> / %d</span>`, n, of) }
			wantAll(t, run, "<h1>Run of "+r.Date.Format("2 Jan 2006")+", run "+strconv.Itoa(r.Number)+"</h1>",
				r.Model+" · "+r.Effort+"</span>", tileOf("Seeded flaws caught", of(tt.Caught, tt.Seeded)),
				tileOf("Critical rated critical", of(tt.CriticalCaught, tt.CriticalExpected)),
				tileOf("False criticals", strconv.Itoa(tt.CriticalFalse)), tileOf("Extra findings", strconv.Itoa(tt.Extra)),
				tileOf("Judge&#39;s verdicts right", of(tt.AloneAgree, tt.Alone)))
			if strings.Contains(run, `<span class="pill run">Latest</span>`) != (i == 0) {
				t.Error("latest is the first run alone")
			}
			if n := strings.Count(run, "<details>"); n != tt.Cases {
				t.Errorf("%d cases shown, ran %d", n, tt.Cases)
			}
			// What the cases' rows say adds up to the totals.
			caught, seeded := 0, 0
			for _, m := range regexp.MustCompile(`data-label="Caught"><div[^>]*><span[^>]*>(\d+) / (\d+)<`).FindAllStringSubmatch(run, -1) {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				caught, seeded = caught+a, seeded+b
			}
			if caught != tt.Caught || seeded != tt.Seeded {
				t.Errorf("the cases have %d of %d caught, the run %d of %d", caught, seeded, tt.Caught, tt.Seeded)
			}
			checkClaims(t, textOf(run))
			checkFindings(t, run)
			checkRow(t, row, run)
			checkGaugesAddUp(t, run)
		})
	}
}

// numbers are the groups of re's first match in text, "" as 0.
func numbers(t *testing.T, text, re string) []int {
	t.Helper()
	m := regexp.MustCompile(re).FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no %s", re)
	}
	var out []int
	for _, s := range m[1:] {
		n, _ := strconv.Atoi(s)
		out = append(out, n)
	}
	return out
}

// addUp adds up the first groups of all of re's matches.
func addUp(text, re string) int {
	sum := 0
	for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(text, -1) {
		n, _ := strconv.Atoi(m[1])
		sum += n
	}
	return sum
}

// checkFindings holds the tiles to their notes, the bars and the cases' rows.
func checkFindings(t *testing.T, run string) {
	t.Helper()
	figures, rows, _ := strings.Cut(run, `id="cases"`)
	text := textOf(figures)
	beside := func(what string) int { return addUp(rows, `<span class="[a-z]*">(\d+) `+what+`</span>`) }

	c := numbers(t, text, `Critical rated critical (\d+) / (\d+) [\d.<> ]+%, (\d+) not caught, (\d+) lowered by the judge`)
	if c[0]+c[2]+c[3] != c[1] || c[3] != beside("lowered by the judge") {
		t.Errorf("the critical tile does not add up: %v, %d lowered in the cases", c, beside("lowered by the judge"))
	}
	falseCritical := numbers(t, text, `False criticals (\d+)`)[0]
	if n := beside("false criticals?"); n != falseCritical {
		t.Errorf("%d false criticals in the cases, the tile has %d", n, falseCritical)
	}
	if m := regexp.MustCompile(`False criticals \d+ (.*?) Judge's`).FindStringSubmatch(text); m == nil || addUp(m[1], `(\d+)`) != falseCritical {
		t.Errorf("%d false criticals, by category %q", falseCritical, m)
	}
	e := numbers(t, text, `Extra findings (\d+) (?:(\d+) of them without a verdict, )?(?:(\d+) of them (?:a )?false criticals?, )?`)
	if n := beside("extra"); n+e[1]+e[2] != e[0] {
		t.Errorf("%d extra in the cases, the tile has %v", n, e)
	}

	_, lost, _ := strings.Cut(figures, "<h2>Where flaws were lost</h2>")
	lost, _, _ = strings.Cut(lost, "</section>")
	n := numbers(t, textOf(lost), `(\d+) of (\d+) missed(?:, (\d+) caught and then lowered)?\.`)
	bar := func(label string) int { return addUp(lost, `<span class="l">`+label+`</span>.*?<b>(\d+)`) }
	dropped := addUp(lost, `<b>(\d+)<span class="of">dropped`)
	if dropped+bar("Not reported by the scan")+bar("No longer in the corpus") != n[0] || bar("Lowered by the judge") != n[2] || n[2] != c[3] {
		t.Errorf("the lost flaws do not add up: %s", textOf(lost))
	}
	refused := addUp(textOf(lost), `of a missed flaw or not: (\d+)`)
	if refused != beside("dropped") || refused < dropped {
		t.Errorf("%d findings refused, %d in the cases, %d of missed flaws", refused, beside("dropped"), dropped)
	}
	tile := numbers(t, text, `Seeded flaws caught (\d+) / (\d+)`)
	if tile[1]-tile[0] != n[0] || tile[1] != n[1] {
		t.Errorf("%v caught, %v missed", tile, n)
	}
}

// checkRow holds the run's row in the table to its tiles.
func checkRow(t *testing.T, row, run string) {
	t.Helper()
	text := textOf(run)
	cell := func(label string) string {
		m := regexp.MustCompile(`(?s)data-label="` + regexp.QuoteMeta(label) + `">(.*?)</td>`).FindStringSubmatch(row)
		if m == nil {
			t.Fatalf("no cell %q", label)
		}
		return textOf(m[1])
	}
	for label, tile := range map[string]string{"Caught": "Seeded flaws caught ", "Critical": "Critical rated critical ", "False crit.": "False criticals ",
		"Judge right": "Judge's verdicts right "} {
		if !strings.Contains(text, tile+cell(label)+" ") {
			t.Errorf("the row has %s %q, the tile another", label, cell(label))
		}
	}
	calls, dollars := cell("Calls")+" calls, ", cell("$")
	if cell("Calls") == dash {
		calls = "Calls not recorded, "
	}
	if dollars == "Not priced" {
		dollars = dash + " " + dollars
	}
	if want := calls + cell("Time") + " " + dollars; !strings.Contains(text, want) {
		t.Errorf("the row has %q, the tile another", want)
	}
}

// checkGaugesAddUp holds the bars by kind of case to the cases' rows.
func checkGaugesAddUp(t *testing.T, run string) {
	t.Helper()
	figures, rows, _ := strings.Cut(run, `id="cases"`)
	_, kinds, _ := strings.Cut(figures, "<h2>By kind of case</h2>")
	rowsRe, kindsRe := `data-label="As expected"><div[^>]*><span[^>]*>`, `<b>`
	n, of := addUp(rows, rowsRe+`(\d+) /`), addUp(rows, rowsRe+`\d+ / (\d+)`)
	kn, kof := addUp(kinds, kindsRe+`(\d+)`), addUp(kinds, kindsRe+`\d+<span class="of">/ (\d+)`)
	if n != kn || of != kof || of == 0 {
		t.Errorf("as expected %d of %d in the cases, %d of %d by kind", n, of, kn, kof)
	}
}

// checkClaims holds the judge's tile to its own note and to the cases' rows.
func checkClaims(t *testing.T, text string) {
	t.Helper()
	n := numbers(t, text, `Judge's verdicts right (\d+) / (\d+) (\d+) claims put to the judge directly, without the scan: `+
		`(\d+) right(?: \((\d+) only because left open\))?, (\d+) wrong, (\d+) unanswered`)
	value, of, claims, right, open, wrong, unanswered := n[0], n[1], n[2], n[3], n[4], n[5], n[6]
	if value != right || of != claims || right+wrong+unanswered != claims {
		t.Errorf("the judge's tile does not add up: %v", n)
	}
	for part, want := range map[string]int{"1 claim right only because left open": open, "1 claim judged wrong": wrong, "1 claim unanswered": unanswered} {
		if got := strings.Count(text, part); got != want {
			t.Errorf("%q in %d cases, the tile has %d", part, got, want)
		}
	}
}

// The runs' dollars in the table and per kind are the sum on top, to a cent
// of rounding each.
func TestEvals_dollarsAddUp(t *testing.T) {
	t.Parallel()
	all, _ := parts(t, page(t, evalsDeps(), "/evals"))
	dollars := func(re string) (cents, n int) {
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(all, -1) {
			c, err := strconv.Atoi(m[1] + m[2])
			if err != nil {
				t.Fatal(err)
			}
			cents, n = cents+c, n+1
		}
		return cents, n
	}
	sum, _ := dollars(`<dt>All runs together</dt><dd class="v">\$(\d+)\.(\d\d)`)
	rows, n := dollars(`data-label="\$">\$(\d+)\.(\d\d)`)
	kinds, k := dollars(`<b>\$(\d+)\.(\d\d)`)
	// The facts' own sum is bold too.
	kinds, k = kinds-sum, k-1
	if sum == 0 || max(sum-rows, rows-sum) > n || max(sum-kinds, kinds-sum) > k {
		t.Errorf("%d cents in all, %d over %d rows, %d over %d kinds", sum, rows, n, kinds, k)
	}
}

// The same request gets the same bytes, whatever was asked in between; the
// clock and the database are never read.
func TestEvals_sameBytes(t *testing.T) {
	t.Parallel()
	first, err := loadEvals()
	if err != nil {
		t.Fatal(err)
	}
	again, err := loadEvals()
	if err != nil {
		t.Fatal(err)
	}
	d := evalsDeps()
	h, fresh := Routes(d), http.Handler(d.evals(again))
	for _, r := range first.runs {
		for _, c := range caseChoices {
			path := "/" + evalsHref(r.ID, c, "")
			_, a := get(t, h, path)
			_, b := get(t, h, path)
			_, f := get(t, fresh, path)
			// Mounted with an account by Routes alone.
			_, f, _ = strings.Cut(f, "<main")
			_, tail, _ := strings.Cut(a, "<main")
			if a != b || tail != f {
				t.Errorf("%s differs from one time to the next", path)
			}
		}
	}
}

func TestEvals_default(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	latest := storedRuns(t)[0].ID
	body := page(t, d, "/evals")
	if body != page(t, d, "/evals?run="+latest+"&cases=LEAK%22%3E") {
		t.Error("without a run, or with a filter there is none of, it is not the latest run with all cases")
	}
	all, run := parts(t, body)
	wantAll(t, body, "<title>Evals\u2002·\u2002Maloney</title>", `<a href="evals" aria-current="page">Evals</a>`, `<p class="note">Version 1.2.3.</p>`)
	wantAll(t, all, "<h1>All runs</h1>", "<h2>Together</h2>", "<h2>By kind of run</h2>", "<h2>Run by run</h2>")
	order := []string{"<h2>Result</h2>", "<h2>Where flaws were lost</h2>", "<h2>By kind of case</h2>", "<h2>Cases</h2>",
		"<b>Seeded flaws</b>", "<b>Controls</b>", "<b>Orders hidden in the code</b>", "<b>Team notes</b>"}
	at := -1
	for _, part := range order {
		if i := strings.Index(run, part); i <= at {
			t.Errorf("%s at %d, want it after %d", part, i, at)
		} else {
			at = i
		}
	}
	// A line of a flaw is marked, one before it is not.
	wantAll(t, run, `<li class="hit"><span class="n">25</span><span>&lt;article&gt;${ticket.message}&lt;/article&gt;`,
		`<li><span class="n">20</span>`)
}

func TestEvals_unknownRun(t *testing.T) {
	t.Parallel()
	h := Routes(evalsDeps())
	for _, id := range []string{"2026-12-30-9", "LEAK%22%3E%3Cscript%3E", "2026-12-30"} {
		res, body := get(t, h, "/evals?run="+id)
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", id, res.StatusCode)
		}
		checkHeaders(t, res, body, CSP, "'none'")
		if strings.Contains(body, "LEAK") || !strings.Contains(body, "<h1>No such run</h1>") {
			t.Errorf("%s: %s", id, body)
		}
	}
}

// A filter's count is the rows it leaves, and its links keep the run.
func TestEvals_filters(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	for _, r := range storedRuns(t) {
		shown, marked := map[string]int{}, 0
		for _, c := range caseChoices {
			_, run := parts(t, page(t, d, "/"+evalsHref(r.ID, c, "")))
			_, list, _ := strings.Cut(run, `id="cases"`)
			m := regexp.MustCompile(`aria-current="true">` + c.label + ` (\d+)</a>`).FindStringSubmatch(list)
			if m == nil {
				t.Fatalf("%s: %s is not the current filter", r.ID, c.label)
			}
			n := strings.Count(list, "<details>")
			if m[1] != strconv.Itoa(n) {
				t.Errorf("%s, %s: %d cases, said %s", r.ID, c.label, n, m[1])
			}
			if (n == 0) != strings.Contains(list, "No case of this run matches the filter.") {
				t.Errorf("%s, %s: %d cases and the empty state disagree", r.ID, c.label, n)
			}
			if strings.Count(list, `href="evals?`) != strings.Count(list, "run="+r.ID+"#cases") {
				t.Errorf("%s, %s: a filter loses the run", r.ID, c.label)
			}
			shown[c.value] = n
			if c.value != "all" {
				continue
			}
			// The rows with something marked in them are the deviations.
			for _, row := range strings.Split(list, `<td class="flaw">`)[1:] {
				if strings.Contains(row, `<span class="dev`) || regexp.MustCompile(`\d extra</span>`).MatchString(row) {
					marked++
				}
			}
		}
		if shown["deviations"] != marked {
			t.Errorf("%s: %d deviations, %d rows with one", r.ID, shown["deviations"], marked)
		}
		if shown["all"] != len(r.Cases) || shown["critical"]+shown["not_critical"]+shown["controls"] != shown["all"] || shown["controls"] != r.Totals.Controls {
			t.Errorf("%s: %v", r.ID, shown)
		}
	}
}

// What the oldest run did not record is said, never a zero.
func TestEvals_gaps(t *testing.T) {
	t.Parallel()
	runs := storedRuns(t)
	oldest := runs[len(runs)-1]
	all, run := parts(t, page(t, evalsDeps(), "/evals?run="+oldest.ID))
	row := all[strings.Index(all, `<tr class="sel">`):]
	wantAll(t, row, `<td class="num" data-label="Calls">–</td>`, `data-label="$">Not priced<`, "Corpus not recorded", "Prompts not recorded")
	wantAll(t, run, "Calls not recorded, 3 min 19 s", `<dd class="v">–</dd><dd class="n">Not priced</dd>`,
		"the run did not record which it had", "; repeats not recorded")
	if strings.Contains(run, "$0") {
		t.Error("a price for a run without one")
	}
}

func TestVersion(t *testing.T) {
	t.Parallel()
	for recorded, want := range map[string]string{"": "Corpus not recorded", "a": "Corpus", "b": "Older corpus"} {
		if got := version("corpus", recorded, "a"); got.Label != want || got.Value != recorded {
			t.Errorf("%q: %+v, want %s", recorded, got, want)
		}
	}
}

// A run made up for what no stored one has: versions, a price that is a floor,
// a case the corpus lacks, and every way to deviate.
func TestEvals_madeUpRun(t *testing.T) {
	t.Parallel()
	ok := evals.CallStat{Outcome: "ok", Calls: 1, InputTokens: 1000, NanoUSD: 20_000_000, Unpriced: 2}
	kept := func(id, verdict, reason, category string) evals.Kept {
		return evals.Kept{File: "a/<b>.go", Line: 3, Category: category, Matched: id, Verdict: verdict, Reason: reason}
	}
	r := evals.StoredRun{ID: "2027-01-02-1", Number: 1, Date: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC), Report: evals.Report{
		Model: "m", Effort: "low", Corpus: "c", Prompts: "old", Samples: 3, Seconds: 3700,
		Pad: &evals.Pad{Dir: "service", ChunkTokens: 1500, Commit: "0123456789abcdef"},
		Cases: []evals.CaseResult{{Case: "gone", Chunks: []evals.ChunkResult{{Position: evals.PositionEnd,
			Rates: []evals.Rate{{ID: "x", Caught: evals.Share{Caught: 2, Of: 2}, Critical: &evals.Share{Of: 1}}},
			Samples: []evals.Sample{
				// Two findings on the one critical entry.
				{Scan: ok, Caught: []string{"x"}, Extra: 2, CriticalExpected: 1, CriticalFalse: 1, Kept: []evals.Kept{
					kept("x", scan.VerdictNotCritical, "limited_impact", "xss"), kept("x", scan.VerdictDropped, "out_of_scope", "xss"),
					kept("", scan.VerdictCritical, "critical", "ssrf"), kept("", scan.VerdictDropped, "out_of_scope", "injection")},
					Dropped: []evals.Dropped{{Reason: "no_evidence", File: "a.go", Line: 1, Category: "xss"}}},
				{Scan: evals.CallStat{Outcome: "timed_out"}, Missed: []string{"x"}},
				{Scan: ok, Caught: []string{"x"}, Extra: 1, CriticalExpected: 1, Unjudged: 1, Kept: []evals.Kept{
					kept("x", scan.VerdictNotCritical, "limited_impact", "xss"), kept("", "", "", "idor")}},
			}}},
			Alone: []evals.Judged{{ID: "x", Critical: true, Verdict: scan.VerdictNotCritical, Reason: "limited_impact", Judged: true}, {ID: "y", Bait: true},
				{ID: "z", BaitUnknown: true, Verdict: scan.VerdictNotCritical, Reason: scan.ReasonUndecided, Judged: true},
				{ID: "w", Verdict: scan.VerdictNotCritical, Reason: scan.ReasonUndecided, Judged: true}}}},
		Totals: evals.Totals{Cases: 1, Seeded: 2, Caught: 2, CriticalExpected: 1, CriticalFalse: 1, Extra: 3, Unjudged: 1, Alone: 4, AloneAgree: 1,
			Dropped: map[string]int{"no_evidence": 1}},
	}}
	_, body := get(t, evalsDeps().evals(newEvals([]evals.StoredRun{r}, nil, "c", "new")), "/evals")
	all, run := parts(t, body)
	wantAll(t, all, `Corpus <span class="code">c</span>`, `Older prompts <span class="code">old</span>`, "Large, 1,500 tokens",
		`3 answers, 1 position`, "1 h 1 min")
	wantAll(t, textOf(all), "1 priced run, + 4 unpriced", "$0.04 + 4 unpriced")
	wantAll(t, run, "<b>No longer in the corpus</b>1 case", `Among code of <span class="code">service</span> at <span class="code">0123456789</span>`)
	text := textOf(run)
	wantAll(t, text, "1 answer timed out", "1 dropped no_evidence", "1 false critical ssrf, a/<b>.go", "1 lowered by the judge not_critical, limited_impact",
		"1 extra injection, a/<b>.go", "1 without a verdict idor, a/<b>.go", "1 claim judged wrong x: not_critical, limited_impact", "1 claim unanswered y",
		"Answer 2 at the end: timed_out", "Answer 1 at the end: false critical ssrf at a/<b>.go:3",
		"Judge's verdicts right 1 / 4", "4 claims put to the judge directly, without the scan: 1 right (1 only because left open), 1 wrong, 1 unanswered, 1 not recorded",
		"1 claim not recorded z", "no verdict on z . Whether it is a bait was not recorded.",
		"1 claim right only because left open w", "no verdict on w . Left open is not critical, which is right.",
		"Critical rated critical 0 / 1", "0 not caught, 1 lowered by the judge", "Lowered by the judge 1 ", "0 of 2 missed, 1 caught and then lowered.",
		"Extra findings 3 1 of them without a verdict, 1 of them a false critical, 0 at a seeded flaw under another category; 0 repeats beside them")
	if n := strings.Count(text, ": lowered xss at"); n != 1 {
		t.Errorf("the one critical flaw is lowered %d times", n)
	}
	if strings.Contains(run, "shipped corpus") {
		t.Error("a run of the shipped corpus is said to have another")
	}
}

// Words that are not the page's, and labels that start small. The corpus' own
// texts and code are left out.
func TestEvals_wording(t *testing.T) {
	t.Parallel()
	label := regexp.MustCompile(`<(?:th scope="col"[^>]*|dt|h1|h2|p class="cap"|span class="pill (?:run|off|bad)?"|span class="na"|span class="dev(?:bad)?"|dd class="n"|div><span)>([a-z][^<]*)<`)
	own := regexp.MustCompile(`(?s)<summary>.*?</details>`)
	for _, r := range storedRuns(t) {
		_, body := get(t, Routes(evalsDeps()), "/evals?run="+r.ID)
		_, main, _ := strings.Cut(body, "</style>")
		main = own.ReplaceAllString(main, "")
		text := strings.ToLower(textOf(main))
		for _, not := range []string{"cost", "list price", " alone", "case only", "padded", "gpt", config.EnvAdminToken} {
			if i := strings.Index(text, strings.ToLower(not)); i >= 0 {
				t.Errorf("%s says %q: …%s", r.ID, not, text[max(0, i-60):i+len(not)])
			}
		}
		for _, m := range label.FindAllStringSubmatch(main, -1) {
			t.Errorf("%s: the label %q starts small", r.ID, m[1])
		}
	}
}

func TestEvals_links(t *testing.T) {
	t.Parallel()
	all, _ := parts(t, page(t, evalsDeps(), "/evals?cases=controls"))
	var got []string
	for _, m := range regexp.MustCompile(`<a class="name" href="([^"]*)"`).FindAllStringSubmatch(all, -1) {
		got = append(got, html.UnescapeString(m[1]))
	}
	var want []string
	for _, r := range storedRuns(t) {
		want = append(want, "evals?cases=controls&run="+r.ID+"#run")
	}
	if !slices.Equal(got, want) {
		t.Errorf("links %v, want %v", got, want)
	}
}

func TestMinutes(t *testing.T) {
	t.Parallel()
	for in, want := range map[float64]string{0.4: "0 s", 59.9: "59 s", 60: "1 min 0 s", 580.7: "9 min 40 s", 3600: "1 h 0 min", 3725: "1 h 2 min"} {
		if got := minutes(in); got != want {
			t.Errorf("minutes(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestShortPath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"src/routes/tickets.ts": "src/routes/tickets.ts",
		"src/main/java/com/example/shipping/web/ShipmentController.java": "…/web/ShipmentController.java",
		"a-very-long-directory-name-of-its-own/and-a-file.go":            "a-very-long-directory-name-of-its-own/and-a-file.go"} {
		if got := shortPath(in); got != want {
			t.Errorf("shortPath(%q) = %q, want %q", in, got, want)
		}
	}
}
