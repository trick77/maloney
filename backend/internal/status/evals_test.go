package status

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/llm"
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

// recordedRef is a release of the newest shipped run's corpus and prompts: the
// embedded ones may have changed since, and no run is owed for that.
func recordedRef(t *testing.T) evalsRef {
	t.Helper()
	ref, newest := shippedRef(), storedRuns(t)[0]
	ref.corpus, ref.prompts = newest.Corpus, newest.Prompts
	return ref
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
	if m := regexp.MustCompile(`False criticals \d+ (.*?)Judge's`).FindStringSubmatch(text); m == nil || addUp(m[1], `(\d+)`) != falseCritical {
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

// The runs' dollars in the table and per kind add up to the sum on top.
func TestEvals_dollarsAddUp(t *testing.T) {
	t.Parallel()
	all, _ := parts(t, page(t, evalsDeps(), "/evals"))
	dollars := func(re string) (cents int) {
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(all, -1) {
			c, err := strconv.Atoi(m[1] + m[2])
			if err != nil {
				t.Fatal(err)
			}
			cents += c
		}
		return cents
	}
	sum := dollars(`<dt>All runs together</dt><dd class="v">\$(\d+)\.(\d\d)`)
	rows := dollars(`<td class="num sum" data-label="\$">\$(\d+)\.(\d\d)`)
	// The facts' own sum is bold too.
	kinds := dollars(`<b>\$(\d+)\.(\d\d)`) - sum
	if sum == 0 || rows != sum || kinds != sum {
		t.Errorf("%d cents in all, %d over the rows, %d over the kinds", sum, rows, kinds)
	}
}

// The same request gets the same bytes, whatever was asked in between and
// whichever process answers: the clock and the database are never read.
func TestEvals_sameBytes(t *testing.T) {
	t.Parallel()
	path := t.TempDir()
	instanceRun(t, path, "2027-01-02", nil)
	d, other := evalsDeps(), evalsDeps()
	d.Evals, other.Evals = evals.NewDir(path), evals.NewDir(path)
	h, again := Routes(d), Routes(other)
	rec, err := d.Evals.Recorded()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rec.Runs {
		for _, c := range caseChoices {
			path := "/" + evalsHref(r.ID, c, "")
			_, a := get(t, h, path)
			_, b := get(t, h, path)
			_, f := get(t, again, path)
			if a != b || a != f {
				t.Errorf("%s differs from one time to the next", path)
			}
		}
	}
}

// instanceRun stores a run of day at path as the command would: the newest
// shipped one's figures, on recordedRef's corpus and prompts unless edit says
// otherwise. It returns the file's name and bytes.
func instanceRun(t *testing.T, path, day string, edit func(*evals.Report)) (string, []byte) {
	t.Helper()
	r := storedRuns(t)[0].Report
	r.Version = "1.2.3"
	if edit != nil {
		edit(&r)
	}
	of, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	name, err := evals.NewDir(path).Write(r, of)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(path, name)) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	return name, raw
}

// shownRun is the id of the run the page shows.
func shownRun(t *testing.T, all string) string {
	t.Helper()
	m := regexp.MustCompile(`href="evals\?run=([^"#&]*)#run" aria-current="true"`).FindStringSubmatch(all)
	if m == nil {
		t.Fatal("no run is marked")
	}
	return m[1]
}

// Which run stands there unasked, and what the first sentence says of it. The
// files come one after the other into the directory of a running service.
func TestEvals_origin(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "evals")
	d := evalsDeps()
	d.Evals = evals.NewDir(path)
	ref := recordedRef(t)
	h := d.evals(ref, d.Evals.Recorded)
	shipped := storedRuns(t)
	sentence := regexp.MustCompile(`<p class="panel origin">(.*?)</p>`)
	check := func(when, query, id, want string) string {
		t.Helper()
		_, body := get(t, h, "/evals"+query)
		all, _ := parts(t, body)
		if got := shownRun(t, all); got != id {
			t.Errorf("%s: %s is shown, want %s", when, got, id)
		}
		got := ""
		if m := sentence.FindStringSubmatch(all); m != nil {
			got = textOf(m[1])
		}
		if got != want {
			t.Errorf("%s: it says %q, want %q", when, got, want)
		}
		return all
	}
	model, oldest := shipped[0].Model, shipped[len(shipped)-1].ID
	made := ": the figures below come from runs shipped with the release, made with " + model
	from := made + " ."
	check("no directory", "", shipped[0].ID, "No run on this instance yet"+from)
	check("no directory, the oldest picked", "?run="+oldest, oldest, "No run on this instance yet"+made+
		" ; the run shown did not record its corpus and prompts, so its figures are not those of this release.")

	if err := os.MkdirAll(path, 0o750); err != nil {
		t.Fatal(err)
	}
	put := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(path, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(shipped[0].File, shipped[0].Raw)
	all := check("a copy of a shipped run", "", shipped[0].ID, "Every run on this instance ships with the release too"+from)
	if n := strings.Count(all, `data-label="Tested"`); n != len(shipped) {
		t.Errorf("%d rows for %d runs", n, len(shipped))
	}
	put("2027-01-01-<b>.json", []byte("{"))
	all = check("a broken file", "", shipped[0].ID, "No readable run on this instance"+from)
	wantAll(t, all, `<h2>Unreadable</h2>`, `<span class="code">2027-01-01-&lt;b&gt;.json</span>: unexpected end of JSON input`)

	instanceRun(t, path, "2027-01-03", func(r *evals.Report) { r.Prompts = "0123456789" })
	const old = "instance-2027-01-03-mimo-v2.6-pro-high"
	const none = "No complete run on this instance has this release's corpus and prompts on record yet: the run shown below ships with the release, made with "
	check("a run with other prompts", "", shipped[0].ID, none+model+" .")
	check("a run with other prompts, an old shipped one picked", "?run="+oldest, oldest, none+shipped[len(shipped)-1].Model+
		" , and did not record its corpus and prompts, so its figures are not those of this release.")
	all = check("a run with other prompts picked", "?run="+old, old, "The run shown below had older prompts: its figures are not those of this release.")
	wantAll(t, all, `title="Corpus `+ref.corpus+`, prompts 0123456789"><span class="l2">Maloney 1.2.3</span><span class="l2">Older prompts</span>`)

	instanceRun(t, path, "2027-01-02", func(r *evals.Report) { r.Version = "dev-abc" })
	check("a run of this state, a shipped one picked", "?run="+shipped[0].ID, shipped[0].ID, "")
	check("a run of this state, an old shipped one picked", "?run="+oldest, oldest,
		"The run shown below did not record its corpus and prompts: its figures are not those of this release.")
	all = check("an older run of this state", "", "instance-2027-01-02-mimo-v2.6-pro-high", "")
	wantAll(t, all, `<span class="l2">Maloney dev-abc</span><span class="l2">Same corpus and prompts as this release</span>`,
		`<span class="l2">Version not recorded</span><span class="l2">Corpus and prompts not recorded</span>`)
	if a, b := strings.Count(all, `<span class="l2">This instance</span>`), strings.Count(all, `<span class="l2">Shipped</span>`); a != 2 || b != len(shipped) {
		t.Errorf("%d runs of this instance and %d shipped, want 2 and %d", a, b, len(shipped))
	}

	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	check("all removed", "", shipped[0].ID, "No run on this instance yet"+from)
}

// The page is held against the embedded corpus and prompts: a run with them
// comes before a newer one of any other.
func TestEvals_ofThisRelease(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	path := t.TempDir()
	d.Evals = evals.NewDir(path)
	name, _ := instanceRun(t, path, "2027-01-02", func(r *evals.Report) { r.Corpus, r.Prompts = shippedRef().corpus, shippedRef().prompts })
	instanceRun(t, path, "2027-01-03", func(r *evals.Report) { r.Prompts = "0123456789" })
	all, _ := parts(t, page(t, d, "/evals"))
	id := "instance-" + strings.TrimSuffix(name, ".json")
	if got := shownRun(t, all); got != id || strings.Contains(all, `class="panel origin"`) {
		t.Errorf("%s is shown, want %s and nothing said of its origin", got, id)
	}
	wantAll(t, rowsOf(all)[id], "Same corpus and prompts as this release")
}

// What the sentence says when shipped runs are of this state, and of several
// models:without a run of the instance's, then with one of another state.
func TestOriginNote(t *testing.T) {
	t.Parallel()
	ref := evalsRef{corpus: "c", prompts: "p"}
	run := func(model, corpus, prompts string) evals.StoredRun {
		return evals.StoredRun{Report: evals.Report{Model: model, Corpus: corpus, Prompts: prompts}}
	}
	shipped := []evals.StoredRun{run("a", "c", "p"), run("b", "x", "y"), run("a", "x", ""), run("d", "c", "p"), run("d", "c", "y"), run("b", "x", "p")}
	local := run("e", "x", "p")
	local.Local = true
	const (
		without = "No run on this instance yet: the figures below come from runs shipped with the release, made with a, b and d"
		with    = "No complete run on this instance has this release's corpus and prompts on record yet: the run shown below ships with the release, made with "
		not     = ", so its figures are not those of this release."
	)
	for i, want := range []struct{ without, with string }{
		{without + ".", with + "a."},
		{without + "; the run shown had an older corpus and older prompts" + not, with + "b, and had an older corpus and older prompts" + not},
		{without + "; the run shown had an older corpus and did not record its prompts" + not,
			with + "a, and had an older corpus and did not record its prompts" + not},
		{without + ".", with + "d."},
		{without + "; the run shown had older prompts" + not, with + "d, and had older prompts" + not},
		{without + "; the run shown had an older corpus" + not, with + "b, and had an older corpus" + not},
	} {
		for of, tc := range map[string]struct {
			runs []evals.StoredRun
			want string
		}{"no local run": {shipped, want.without}, "a local run": {append([]evals.StoredRun{local}, shipped...), want.with}} {
			var got strings.Builder
			for _, s := range originNote(evals.Recorded{Runs: tc.runs}, shipped[i], ref) {
				got.WriteString(s.Text)
			}
			if got.String() != tc.want {
				t.Errorf("run %d, %s: %q, want %q", i, of, got.String(), tc.want)
			}
		}
	}
}

// silent finds nothing, and gives no answer after a number of scans.
type silent struct{ scans int }

func (s *silent) Ask(_ context.Context, _, _ string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	if schema.Name == scan.SchemaName {
		if s.scans--; s.scans < 0 {
			return "", llm.CallCost{}, llm.OutcomeTooLarge, errors.New("too large")
		}
		return `{"findings": []}`, llm.CallCost{Answered: true}, llm.OutcomeOK, nil
	}
	return `{"verdicts": [], "needs": []}`, llm.CallCost{Answered: true}, llm.OutcomeOK, nil
}

// answeredRun stores a run of day at path of whose 170 scans answered did.
func answeredRun(t *testing.T, path, day string, answered int) (string, []byte) {
	t.Helper()
	r, err := evals.Record(t.Context(), evals.Options{Asker: &silent{answered}, Count: func(s string) int { return len(s) / 4 },
		Budget: config.DefaultChunkTokens, Samples: 5, Parallel: 1}, shippedRef().cases, "m", "high")
	if err != nil {
		t.Fatal(err)
	}
	if got, of := r.Scans(); got != answered || of != 170 {
		t.Fatalf("%d of %d scans answered, want %d of 170", got, of, answered)
	}
	return instanceRun(t, path, day, func(out *evals.Report) {
		r.Corpus, r.Prompts = out.Corpus, out.Prompts
		*out = r
	})
}

// rowsOf are the table's rows by the run's id.
func rowsOf(all string) map[string]string {
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(?s)<a class="name" href="evals\?run=([^"#&]*)#run".*?</tr>`).FindAllStringSubmatch(all, -1) {
		out[m[1]] = m[0]
	}
	return out
}

// Rates are over the answers alone: every run that lacks some says so in its
// row and in its head, and no other does.
func TestEvals_unanswered(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	path := t.TempDir()
	d.Evals = evals.NewDir(path)
	for day, answered := range map[string]int{"2027-01-02": 170, "2027-01-03": 153, "2027-01-04": 152, "2027-01-05": 3, "2027-01-06": 0} {
		answeredRun(t, path, day, answered)
	}
	rec, err := d.Evals.Recorded()
	if err != nil || len(rec.Unreadable) > 0 {
		t.Fatal(err, rec.Unreadable)
	}
	h := Routes(d)
	said := 0
	for _, r := range rec.Runs {
		answered, asked := 0, 0
		for _, c := range r.Cases {
			for _, ch := range c.Chunks {
				for _, s := range ch.Samples {
					asked++
					if s.Scan.Outcome == llm.OutcomeOK.String() {
						answered++
					}
				}
			}
		}
		_, body := get(t, h, "/evals?run="+r.ID)
		all, run := parts(t, body)
		head, _, _ := strings.Cut(run, "</section>")
		for where, text := range map[string]string{"row": rowsOf(all)[r.ID], "head": head} {
			if text == "" {
				t.Fatalf("%s: no %s", r.ID, where)
			}
			if has := strings.Contains(text, fmt.Sprintf(">%d of %d scans answered<", answered, asked)); has != (answered < asked) {
				t.Errorf("%s, %d of %d answered: said in the %s: %v", r.ID, answered, asked, where, has)
			}
			if answered == asked && strings.Contains(text, "scans answered") {
				t.Errorf("%s: a run without a gap has a line in the %s", r.ID, where)
			}
			if has := strings.Contains(text, `<span class="pill warn">Incomplete</span>`); has != (answered*10 < asked*9) {
				t.Errorf("%s, %d of %d answered: marked in the %s: %v", r.ID, answered, asked, where, has)
			}
		}
		if answered < asked {
			said++
		}
		if answered == 0 && strings.Count(run, `<dd class="n">No scan answered</dd>`) != 2 {
			t.Errorf("%s: the rates of no answer read %s", r.ID, textOf(run)[:600])
		}
	}
	if said < 5 { // four from here, and shipped ones
		t.Errorf("%d runs with a gap", said)
	}
}

// An incomplete run is there to pick and to download, and never what the page
// shows unasked.
func TestEvals_incompleteRun(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	path := t.TempDir()
	d.Evals = evals.NewDir(path)
	h := d.evals(recordedRef(t), d.Evals.Recorded)
	name, raw := answeredRun(t, path, "2027-01-04", 152)
	id := "instance-" + strings.TrimSuffix(name, ".json")
	runs := storedRuns(t)
	shipped, oldest := runs[0].ID, runs[len(runs)-1].ID
	open := func(query string) string {
		t.Helper()
		_, body := get(t, h, "/evals"+query)
		if _, again := get(t, h, "/evals"+query); again != body {
			t.Errorf("%q differs from one time to the next", query)
		}
		all, _ := parts(t, body)
		return all
	}
	all := open("")
	if got := shownRun(t, all); got != shipped {
		t.Errorf("%s is shown, want the shipped %s", got, shipped)
	}
	wantAll(t, all, "No complete run on this instance yet: the run shown below ships with the release.", `>152 of 170 scans answered<`)
	wantAll(t, open("?run="+oldest), "No complete run on this instance yet: the run shown below ships with the release and did not record its corpus and prompts, "+
		"so its figures are not those of this release.")
	all = open("?run=" + id)
	if got := shownRun(t, all); got != id || strings.Contains(all, `class="panel origin"`) {
		t.Errorf("%s is shown, want %s and nothing said of its origin", got, id)
	}
	if res, body := get(t, Routes(d), "/evals/run.json?run="+id); res.StatusCode != http.StatusOK || body != string(raw) {
		t.Errorf("its file: %d, %d bytes", res.StatusCode, len(body))
	}

	// The incomplete one has this release's corpus and prompts, the complete
	// one recorded none.
	instanceRun(t, path, "2027-01-03", func(r *evals.Report) { r.Corpus, r.Prompts = "", "" })
	all = open("")
	if got := shownRun(t, all); got != shipped {
		t.Errorf("%s is shown, want the shipped %s", got, shipped)
	}
	wantAll(t, textOf(all), "No complete run on this instance has this release's corpus and prompts on record yet: "+
		"the run shown below ships with the release, made with "+runs[0].Model+" .")

	older, _ := answeredRun(t, path, "2027-01-02", 153)
	all = open("")
	if got := shownRun(t, all); got != "instance-"+strings.TrimSuffix(older, ".json") || strings.Contains(all, `class="panel origin"`) {
		t.Errorf("%s is shown, want the older complete run", got)
	}
}

// A run without a price, as behind a gateway that names none, is said to be so
// once and not again as its calls.
func TestEvals_unpricedRun(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	path := t.TempDir()
	d.Evals = evals.NewDir(path)
	instanceRun(t, path, "2027-01-02", func(r *evals.Report) {
		free := func(s *evals.CallStat) {
			if s != nil {
				s.NanoUSD, s.Unpriced = 0, s.Calls
			}
		}
		for i := range r.Cases {
			for j := range r.Cases[i].Chunks {
				for k := range r.Cases[i].Chunks[j].Samples {
					free(&r.Cases[i].Chunks[j].Samples[k].Scan)
					free(r.Cases[i].Chunks[j].Samples[k].Judge)
				}
			}
			free(r.Cases[i].JudgeAlone)
			free(r.Cases[i].JudgeRecheck)
		}
	})
	all, _ := parts(t, page(t, d, "/evals"))
	wantAll(t, all, `data-label="$">Not priced</td>`, `data-label="$">–<span class="un">1 not priced</span></td>`, "2 not priced")
	if strings.Contains(all, "unpriced") {
		t.Error("its calls are said to be unpriced too")
	}
}

// The origins' runs, calls, tokens and dollars add up to those of all.
func TestEvals_originsAddUp(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	path := t.TempDir()
	d.Evals = evals.NewDir(path)
	instanceRun(t, path, "2027-01-02", nil)
	instanceRun(t, path, "2027-01-02", nil)
	all, _ := parts(t, page(t, d, "/evals"))
	_, table, _ := strings.Cut(all, `<table class="t cards origins">`)
	table, _, _ = strings.Cut(table, "</table>")
	digits := strings.NewReplacer(",", "", "$", "", ".", "")
	for _, label := range []string{"Runs", "Calls", "Input tokens", "Output tokens", "$"} {
		var n []int
		for _, m := range regexp.MustCompile(`data-label="`+regexp.QuoteMeta(label)+`">([^<]*)<`).FindAllStringSubmatch(table, -1) {
			v, err := strconv.Atoi(digits.Replace(m[1]))
			if err != nil {
				t.Fatal(err)
			}
			n = append(n, v)
		}
		if len(n) != 3 || n[0] == 0 || n[1] == 0 || n[0]+n[1] != n[2] {
			t.Errorf("%s: %v", label, n)
		}
	}
	rows := 0
	for _, m := range regexp.MustCompile(`<td class="num sum" data-label="\$">\$(\d+)\.(\d\d)`).FindAllStringSubmatch(all, -1) {
		c, _ := strconv.Atoi(m[1] + m[2])
		rows += c
	}
	if sum := regexp.MustCompile(`<dt>All runs together</dt><dd class="v">\$([\d.]+)`).FindStringSubmatch(all); sum == nil ||
		strconv.Itoa(rows) != digits.Replace(sum[1]) {
		t.Errorf("%d cents over the rows, %v in all", rows, sum)
	}
}

// Every run's link answers its file's own bytes.
func TestEvals_file(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	path := t.TempDir()
	d.Evals = evals.NewDir(path)
	want := map[string][]byte{}
	for _, r := range storedRuns(t) {
		raw, err := os.ReadFile(filepath.Join("..", "evals", "results", r.File)) //nolint:gosec // G304: a file of this repository
		if err != nil {
			t.Fatal(err)
		}
		want[r.File] = raw
	}
	name, raw := instanceRun(t, path, "2027-01-02", nil)
	want[name] = raw
	h := Routes(d)
	_, body := get(t, h, "/evals")
	links := regexp.MustCompile(`href="([^"]*)" title="Result file ([^"]*)">JSON</a>`).FindAllStringSubmatch(body, -1)
	if len(links) != len(want) {
		t.Errorf("%d links for %d runs", len(links), len(want))
	}
	for _, m := range links {
		res, got := get(t, h, "/"+html.UnescapeString(m[1]))
		if res.StatusCode != http.StatusOK || got != string(want[m[2]]) || res.Header.Get("Content-Type") != "application/json" ||
			res.Header.Get("Content-Disposition") != `attachment; filename="`+m[2]+`"` || res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s = %d, %v, %d bytes", m[1], res.StatusCode, res.Header, len(got))
		}
	}
	for _, q := range []string{"", "?run=", "?run=nope", "?run=" + name, "?run=../../secret"} {
		res, body := get(t, h, "/evals/run.json"+q)
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%q = %d, want 404", q, res.StatusCode)
		}
		checkHeaders(t, res, body, csp(nestedCSS, "'none'"), "'none'")
		wantAll(t, body, "<h1>No such run</h1>", `href="../icon.svg`, `url("../fonts/`)
	}
}

func TestEvals_default(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	latest := storedRuns(t)[0].ID
	h := d.evals(recordedRef(t), d.Evals.Recorded)
	_, body := get(t, h, "/evals")
	if _, picked := get(t, h, "/evals?run="+latest+"&cases=LEAK%22%3E"); body != picked {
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
	wantAll(t, row, `<td class="num" data-label="Calls">–</td>`, `data-label="$">Not priced<`, "Version not recorded", "Corpus and prompts not recorded")
	wantAll(t, run, "Calls not recorded, 3 min 19 s", `<dd class="v">–</dd><dd class="n">Not priced</dd>`,
		"the run did not record which it had", "; repeats not recorded")
	if strings.Contains(run, "$0") {
		t.Error("a price for a run without one")
	}
}

// The fingerprints decide, whatever the version says.
func TestTested(t *testing.T) {
	t.Parallel()
	ref := evalsRef{corpus: "c", prompts: "p"}
	for _, tc := range []struct{ version, corpus, prompts, want string }{
		{"0.0.1", "c", "p", "Maloney 0.0.1|Same corpus and prompts as this release|corpus c, prompts p"},
		{"", "c", "old", "Version not recorded|Older prompts|corpus c, prompts old"},
		{"1.2.3", "old", "p", "Maloney 1.2.3|Older corpus|corpus old, prompts p"},
		{"dev-abc", "old", "old", "Maloney dev-abc|Older corpus|Older prompts|corpus old, prompts old"},
		{"", "", "p", "Version not recorded|Corpus not recorded|prompts p"},
		{"", "", "", "Version not recorded|Corpus and prompts not recorded|"},
	} {
		v := tested(evals.StoredRun{Report: evals.Report{Version: tc.version, Corpus: tc.corpus, Prompts: tc.prompts}}, ref)
		if got := v.Version + "|" + strings.Join(v.State, "|") + "|" + v.Title; got != tc.want {
			t.Errorf("%q, want %q", got, tc.want)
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
	_, body := get(t, evalsDeps().evals(evalsRef{corpus: "c", prompts: "new"},
		func() (evals.Recorded, error) { return evals.Recorded{Runs: []evals.StoredRun{r}}, nil }), "/evals?run="+r.ID)
	all, run := parts(t, body)
	wantAll(t, all, `title="Corpus c, prompts old"`, "Older prompts", "Large, 1,500 tokens",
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
