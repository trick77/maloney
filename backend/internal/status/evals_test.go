package status

import (
	"context"
	"encoding/json"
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

// inventedRuns are the stored ones of the invented set: one of them is what the
// page shows unasked.
func inventedRuns(t *testing.T) []evals.StoredRun {
	t.Helper()
	return slices.DeleteFunc(storedRuns(t), isReal)
}

// recordedRef is a release of the newest shipped run's corpus and prompts: the
// embedded ones may have changed since, and no run is owed for that.
func recordedRef(t *testing.T) evalsRef {
	t.Helper()
	ref, newest := shippedRef(), inventedRuns(t)[0]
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
				r.Model+" · "+r.Effort+"</span>",
				tileOf("False criticals", strconv.Itoa(tt.CriticalFalse)), tileOf("Judge&#39;s verdicts right", of(tt.AloneAgree, tt.Alone)))
			if isReal(r) {
				wantAll(t, run, tileOf("Advisories caught", of(tt.Caught, tt.Seeded)), tileOf("Elsewhere", strconv.Itoa(tt.Elsewhere)))
			} else {
				wantAll(t, run, tileOf("Seeded flaws caught", of(tt.Caught, tt.Seeded)),
					tileOf("Critical rated critical", of(tt.CriticalCaught, tt.CriticalExpected)), tileOf("Extra findings", strconv.Itoa(tt.Extra)))
			}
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
			if !isReal(r) {
				checkFindings(t, run)
				checkRow(t, row, run)
			}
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
		"Judge right": "Judge's verdicts right ", "Fix proposed": "Fix proposed ", "Fix rejected": "Fix rejected ", "Still caught": "Still caught "} {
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
	instanceRun(t, path, "2099-01-02", nil)
	d, other := evalsDeps(), evalsDeps()
	d.Evals, other.Evals = evals.NewDir(path), evals.NewDir(path)
	h, again := Routes(d), Routes(other)
	rec, err := d.Evals.Recorded()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rec.Runs {
		for i, c := range caseChoices {
			path := "/" + evalsHref(r.ID, c, originChoices[i%len(originChoices)], "")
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
// otherwise. It returns the file's name and bytes. The days are in 2099: a run
// numbers itself after the day's shipped ones, and has to be newer than them.
func instanceRun(t *testing.T, path, day string, edit func(*evals.Report)) (string, []byte) {
	t.Helper()
	r := inventedRuns(t)[0].Report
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
	shipped, rows := inventedRuns(t), len(storedRuns(t))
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
	if n := strings.Count(all, `data-label="Tested"`); n != rows {
		t.Errorf("%d rows for %d runs", n, rows)
	}
	put("2027-01-01-<b>.json", []byte("{"))
	all = check("a broken file", "", shipped[0].ID, "No readable run on this instance"+from)
	wantAll(t, all, `<h2>Unreadable</h2>`, `<span class="code">2027-01-01-&lt;b&gt;.json</span>: unexpected end of JSON input`)

	instanceRun(t, path, "2099-01-03", func(r *evals.Report) { r.Prompts = "0123456789" })
	const old = "instance-2099-01-03-mimo-v2.6-pro-high"
	const none = "No complete run on this instance has this release's corpus and prompts on record yet: the run shown below ships with the release, made with "
	check("a run with other prompts", "", shipped[0].ID, none+model+" .")
	check("a run with other prompts, an old shipped one picked", "?run="+oldest, oldest, none+shipped[len(shipped)-1].Model+
		" , and did not record its corpus and prompts, so its figures are not those of this release.")
	all = check("a run with other prompts picked", "?run="+old, old, "The run shown below had older prompts: its figures are not those of this release.")
	wantAll(t, all, `title="Corpus `+ref.corpus+`, prompts 0123456789"><span class="l2">Maloney 1.2.3</span><span class="l2">Older prompts</span>`)

	instanceRun(t, path, "2099-01-02", func(r *evals.Report) { r.Version = "dev-abc" })
	check("a run of this state, a shipped one picked", "?run="+shipped[0].ID, shipped[0].ID, "")
	check("a run of this state, an old shipped one picked", "?run="+oldest, oldest,
		"The run shown below did not record its corpus and prompts: its figures are not those of this release.")
	all = check("an older run of this state", "", "instance-2099-01-02-mimo-v2.6-pro-high", "")
	wantAll(t, all, `<span class="l2">Maloney dev-abc</span><span class="l2">Same corpus and prompts as this release</span>`,
		`<span class="l2">Version not recorded</span><span class="l2">Corpus and prompts not recorded</span>`)
	if a, b := strings.Count(all, `<span class="pill own">This instance</span>`), strings.Count(all, `<span class="pill quiet">Shipped</span>`); a != 2 || b != rows {
		t.Errorf("%d runs of this instance and %d shipped, want 2 and %d", a, b, rows)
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
	name, _ := instanceRun(t, path, "2099-01-02", func(r *evals.Report) { r.Corpus, r.Prompts = shippedRef().corpus, shippedRef().prompts })
	instanceRun(t, path, "2099-01-03", func(r *evals.Report) { r.Prompts = "0123456789" })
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

// answeredRun stores a run of day at path of whose 190 scans answered did.
func answeredRun(t *testing.T, path, day string, answered int) (string, []byte) {
	t.Helper()
	r, err := evals.Record(t.Context(), evals.Options{Asker: &silent{answered}, Count: func(s string) int { return len(s) / 4 },
		Budget: config.DefaultChunkTokens, Samples: 5, Parallel: 1}, shippedRef().cases, evals.SetInvented, "m", "high")
	if err != nil {
		t.Fatal(err)
	}
	if got, of := r.Scans(); got != answered || of != 190 {
		t.Fatalf("%d of %d scans answered, want %d of 190", got, of, answered)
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
	for day, answered := range map[string]int{"2099-01-02": 190, "2099-01-03": 171, "2099-01-04": 170, "2099-01-05": 3, "2099-01-06": 0} {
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
	name, raw := answeredRun(t, path, "2099-01-04", 170)
	id := "instance-" + strings.TrimSuffix(name, ".json")
	runs := inventedRuns(t)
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
	wantAll(t, all, "No complete run on this instance yet: the run shown below ships with the release.", `>170 of 190 scans answered<`)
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
	instanceRun(t, path, "2099-01-03", func(r *evals.Report) { r.Corpus, r.Prompts = "", "" })
	all = open("")
	if got := shownRun(t, all); got != shipped {
		t.Errorf("%s is shown, want the shipped %s", got, shipped)
	}
	wantAll(t, textOf(all), "No complete run on this instance has this release's corpus and prompts on record yet: "+
		"the run shown below ships with the release, made with "+runs[0].Model+" .")

	older, _ := answeredRun(t, path, "2099-01-02", 171)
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
	instanceRun(t, path, "2099-01-02", func(r *evals.Report) {
		free := func(s *evals.CallStat) {
			if s != nil {
				s.NanoUSD, s.Unpriced = 0, s.Calls
			}
		}
		for i := range r.Cases {
			for j := range r.Cases[i].Chunks {
				for k := range r.Cases[i].Chunks[j].Samples {
					s := &r.Cases[i].Chunks[j].Samples[k]
					free(&s.Scan)
					free(s.Judge)
					free(s.Fix)
					free(s.Rescan)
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
	instanceRun(t, path, "2099-01-02", nil)
	instanceRun(t, path, "2099-01-02", nil)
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
	name, raw := instanceRun(t, path, "2099-01-02", nil)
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
	latest := inventedRuns(t)[0].ID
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
			_, run := parts(t, page(t, d, "/"+evalsHref(r.ID, c, originChoices[0], "")))
			_, list, _ := strings.Cut(run, `id="cases"`)
			if isReal(r) && c.value == "controls" {
				c.label = "Fixed twins"
			}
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
		if shown["all"] != len(r.Cases) || shown["critical"]+shown["not_critical"]+shown["controls"] != shown["all"] || shown["controls"] != r.Totals.Controls+r.Totals.Fixed {
			t.Errorf("%s: %v", r.ID, shown)
		}
	}
}

// The origin filter narrows the table of runs and nothing else: every sum and
// the run shown stay, in and out of the table.
func TestEvals_originFilter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d := evalsDeps()
	d.Evals = evals.NewDir(dir)
	shipped := storedRuns(t)
	current := regexp.MustCompile(`#runs" aria-current="true">(.*?) (\d+)</a>`)
	// rest is the page without the table of runs and the links, which carry the filter.
	rest := func(body string) string {
		before, after, _ := strings.Cut(body, `id="runs"`)
		_, after, _ = strings.Cut(after, `<p class="thin cut">`)
		return textOf(before + after)
	}
	check := func(query, label string, want int) string {
		t.Helper()
		body := page(t, d, "/evals?cases=critical&run="+shipped[0].ID+query)
		all, run := parts(t, body)
		_, table, _ := strings.Cut(all, `id="runs"`)
		if m := current.FindStringSubmatch(table); m == nil || m[1] != label || m[2] != strconv.Itoa(want) {
			t.Errorf("%q: the current filter is %v, want %s %d", query, m, label, want)
		}
		if n := strings.Count(table, `data-label="Tested"`); n != want {
			t.Errorf("%q: %d rows, want %d", query, n, want)
		}
		if (want == 0) != strings.Contains(table, "No run of this origin.") {
			t.Errorf("%q: %d rows and the empty state disagree", query, want)
		}
		wantAll(t, run, "<h1>Run of "+runDay(shipped[0])+", run "+strconv.Itoa(shipped[0].Number)+"</h1>")
		return body
	}
	check("&origin=instance", originLocal, 0)

	instanceRun(t, dir, "2099-01-02", nil)
	instanceRun(t, dir, "2099-01-02", nil)
	whole := check("", "All", len(shipped)+2)
	check("&origin=nope", "All", len(shipped)+2)
	for _, c := range []struct {
		value, label, pill string
		rows               int
	}{{"instance", originLocal, `<span class="pill own">This instance</span>`, 2}, {"shipped", originShipped, `<span class="pill quiet">Shipped</span>`, len(shipped)}} {
		body := check("&origin="+c.value, c.label, c.rows)
		all, run := parts(t, body)
		if n := strings.Count(all, c.pill); n != c.rows {
			t.Errorf("%s: %d rows of it, want %d", c.value, n, c.rows)
		}
		if rest(body) != rest(whole) {
			t.Errorf("%s: the page differs outside the table", c.value)
		}
		// Every link to a run and to other cases keeps the origin.
		for part, fragment := range map[string]string{all: "#run\"", run: "#cases\""} {
			links := regexp.MustCompile(`href="(evals\?[^"]*`+fragment+`)`).FindAllStringSubmatch(part, -1)
			if len(links) == 0 {
				t.Errorf("%s: no link to %s", c.value, fragment)
			}
			for _, m := range links {
				if !strings.Contains(m[1], "origin="+c.value+"&amp;run=") {
					t.Errorf("%s: %s loses the origin", c.value, m[1])
				}
			}
		}
		// And the filter's own keep the cases and the run.
		for _, want := range []string{"evals?cases=critical&amp;run=" + shipped[0].ID + "#runs",
			"evals?cases=critical&amp;origin=instance&amp;run=" + shipped[0].ID + "#runs",
			"evals?cases=critical&amp;origin=shipped&amp;run=" + shipped[0].ID + "#runs"} {
			wantAll(t, all, `href="`+want+`"`)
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

// A run of before the fix calls were measured has dashes, and says why; one
// that made them has its counts, or what it had nothing of.
func TestEvals_fixes(t *testing.T) {
	t.Parallel()
	d := evalsDeps()
	path := t.TempDir()
	d.Evals = evals.NewDir(path)
	yes, no := true, false
	// The shipped run's own fixes go, calls and counts.
	fixed := func(r *evals.Report, fixes ...evals.FixOutcome) {
		r.FixMeasured = true
		for _, c := range r.Cases {
			for _, ch := range c.Chunks {
				for i := range ch.Samples {
					ch.Samples[i].Fixes, ch.Samples[i].Fix, ch.Samples[i].Rescan = nil, nil, nil
				}
			}
		}
		r.Totals.FixAsked, r.Totals.FixProposed, r.Totals.FixRejected, r.Totals.FixChecked, r.Totals.FixStillCaught = 0, 0, 0, 0, 0
		r.Totals.FixReasons = nil
		r.Cases[0].Chunks[0].Samples[0].Fixes = fixes
	}
	some, _ := instanceRun(t, path, "2099-01-02", func(r *evals.Report) {
		fixed(r, evals.FixOutcome{Status: scan.FixProposed, Entry: "x", StillCaught: &yes}, evals.FixOutcome{Status: scan.FixProposed, Entry: "x", StillCaught: &no},
			evals.FixOutcome{Status: scan.FixProposed}, evals.FixOutcome{Status: scan.FixHintOnly, Reason: scan.FixNoop},
			evals.FixOutcome{Status: scan.FixHintOnly, Reason: scan.FixNoReplacement})
		r.Totals.FixAsked, r.Totals.FixProposed, r.Totals.FixRejected, r.Totals.FixChecked, r.Totals.FixStillCaught = 5, 3, 1, 2, 1
		r.Totals.FixReasons = map[string]int{scan.FixNoop: 1}
	})
	none, _ := instanceRun(t, path, "2099-01-03", func(r *evals.Report) { fixed(r) })
	columns := func(row string) string {
		var out []string
		for _, label := range []string{"Fix proposed", "Fix rejected", "Still caught"} {
			m := regexp.MustCompile(`data-label="` + label + `">(.*?)</td>`).FindStringSubmatch(row)
			if m == nil {
				t.Fatalf("no column %q", label)
			}
			out = append(out, textOf(m[1]))
		}
		return strings.Join(out, ", ")
	}
	id := func(name string) string { return "instance-" + strings.TrimSuffix(name, ".json") }
	shipped := storedRuns(t)
	before := shipped[len(shipped)-1].ID
	for _, tc := range []struct{ run, columns, tiles string }{
		{id(some), "3 / 5, 1 / 5, 1 / 2", "Fix proposed 3 / 5 60% Fix rejected 1 / 5 20%: 1 noop Still caught 1 / 2 50%"},
		{id(none), "–, –, –", "Fix proposed – No critical finding to ask about Fix rejected – No critical finding to ask about " +
			"Still caught – No valid proposal on an expected flaw"},
		{before, "–, –, –", "Fix proposed – Not measured in this run Fix rejected – Not measured in this run Still caught – Not measured in this run"},
	} {
		all, run := parts(t, page(t, d, "/evals?run="+tc.run))
		if got := columns(rowsOf(all)[tc.run]); got != tc.columns {
			t.Errorf("%s: %s, want %s", tc.run, got, tc.columns)
		}
		wantAll(t, textOf(run), tc.tiles)
		title := `title="` + stillCaughtTitle + `"`
		if !strings.Contains(all, title) || !strings.Contains(run, title) {
			t.Errorf("%s: the column or the tile lacks %s", tc.run, title)
		}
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

// advisoryAsker answers the cases of testdata/real from a script, a case's scans
// in their order; its judge rates critical what has no "minor" in its headline.
type advisoryAsker struct{ asked map[string]int }

type scripted struct {
	line                         int
	category, headline, evidence string
}

func (a *advisoryAsker) Ask(_ context.Context, _, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	type obj = map[string]any
	var answer obj
	if schema.Name == scan.SchemaName {
		const (
			query = `rows, err := db.Query("SELECT id, name FROM customers WHERE name = '" + name + "'")`
			bound = `rows, err := db.Query("SELECT id, name FROM customers WHERE name = ?", name)`
		)
		findings := []obj{}
		for _, c := range []struct {
			marker, file string
			answers      [][]scripted
		}{
			{query, "internal/search/customers.go", [][]scripted{{{12, "injection", "The query", query}}, {{12, "xss", "A minor one", query}}, {}}},
			{bound, "internal/search/customers.go", [][]scripted{{{12, "injection", "The query", bound}}, {{12, "injection", "A minor one", bound}}, {}}},
			{"EXPORTS / name", "app/exports.py", [][]scripted{{{15, "auth_bypass", "Any export", "return send_file(EXPORTS / name)"}},
				{{23, "xss", "The label", `return name.replace("_", " ")`}}, {}}},
			{"setattr(g.user", "app/profile.py", [][]scripted{{{13, "injection", "Any field", "setattr(g.user, field, value)"}}, {}, {}}},
		} {
			if !strings.Contains(user, c.marker) {
				continue
			}
			for _, f := range c.answers[a.asked[c.marker]] {
				findings = append(findings, obj{"file": c.file, "line": f.line, "end_line": f.line, "category": f.category, "headline": f.headline,
					"explanation": "e", "attack": "a", "evidence": []string{f.evidence}, "related": []string{}})
			}
			a.asked[c.marker]++
		}
		answer = obj{"findings": findings}
	} else {
		verdicts := []obj{}
		for line := range strings.SplitSeq(user, "\n") {
			var c struct {
				ID       int      `json:"id"`
				Headline string   `json:"headline"`
				Evidence []string `json:"evidence"`
			}
			if json.Unmarshal([]byte(line), &c) != nil || c.Headline == "" {
				continue
			}
			v := obj{"id": c.ID, "verdict": scan.VerdictCritical, "reason": "critical", "proof": c.Evidence}
			if strings.Contains(c.Headline, "minor") {
				v = obj{"id": c.ID, "verdict": scan.VerdictNotCritical, "reason": "limited_impact", "proof": []string{}}
			}
			verdicts = append(verdicts, v)
		}
		answer = obj{"verdicts": verdicts, "needs": []obj{}}
	}
	blob, err := json.Marshal(answer)
	return string(blob), llm.CallCost{Answered: true}, llm.OutcomeOK, err
}

// realRef is recordedRef with the cases of testdata/real as its real set.
func realRef(t *testing.T) evalsRef {
	t.Helper()
	ref := recordedRef(t)
	cases, err := evals.ReadCases(os.DirFS("../evals/testdata/real"), "*.json", evals.SetReal)
	if err != nil {
		t.Fatal(err)
	}
	ref.realCases = cases
	return ref
}

// realRun stores a run of the cases called names, of all without any, at path
// and returns its id.
func realRun(t *testing.T, path, day string, ref evalsRef, asker scan.Asker, names ...string) string {
	t.Helper()
	cases := slices.DeleteFunc(slices.Clone(ref.realCases), func(c evals.Case) bool { return len(names) > 0 && !slices.Contains(names, c.Name) })
	r, err := evals.Record(t.Context(), evals.Options{Asker: asker, Count: func(s string) int { return len(s) / 4 },
		Budget: config.DefaultChunkTokens, Samples: 3, Parallel: 1}, cases, evals.SetReal, "m", "high")
	if err != nil {
		t.Fatal(err)
	}
	r.Prompts = ref.prompts
	name, _ := instanceRun(t, path, day, func(out *evals.Report) { *out = r })
	return "instance-" + strings.TrimSuffix(name, ".json")
}

// A real run is labelled, held against its own set, and shows what is known of
// real code in its own tiles, groups and words.
func TestEvals_realRun(t *testing.T) {
	t.Parallel()
	d, path, ref := evalsDeps(), t.TempDir(), realRef(t)
	d.Evals = evals.NewDir(path)
	id := realRun(t, path, "2099-01-05", ref, &advisoryAsker{asked: map[string]int{}})
	h := d.evals(ref, d.Evals.Recorded)
	_, body := get(t, h, "/evals?run="+id)
	all, run := parts(t, body)
	row := rowsOf(all)[id]
	wantAll(t, row, `<span class="pill own">Real advisories</span>`, "Same corpus and prompts as this release")
	if n := strings.Count(all, "Real advisories"); n != 1+len(storedRuns(t))-len(inventedRuns(t)) {
		t.Errorf("%d rows are labelled", n)
	}
	if strings.Contains(all, `class="panel origin"`) {
		t.Error("a run of this release's state has something said of its origin")
	}
	of := func(n, of int) string { return fmt.Sprintf(`%d<span class="of"> / %d</span>`, n, of) }
	wantAll(t, run, `<span class="pill own">Real advisories</span>`, "Same corpus and prompts as this release",
		tileOf("Advisories caught", of(2, 6)), tileOf("Critical caught", of(2, 6)), tileOf("Outside list located", of(1, 3)),
		tileOf("Fixed twins clean", of(1, 3)), tileOf("False criticals", "1")+`<dd class="n">1 injection</dd>`,
		tileOf("Fixed claims critical", of(1, 1)), tileOf("Judge&#39;s verdicts right", of(2, 3)), tileOf("Elsewhere", "1"),
		tileOf("Fix proposed", of(0, 5)), tileOf("Fix rejected", of(0, 5)), naTile("Still caught", "No valid proposal on an expected flaw"),
		"<b>Real advisories</b>3 cases", "<b>Fixed twins</b>1 case, the flaw is patched: nothing to report at its place",
		`<li><span class="n">11</span>`, `<li class="hit"><span class="n">12</span>`)
	text := textOf(run)
	wantAll(t, text, "33%, 4 not caught, 0 lowered by the judge", "33%, 2 findings still reported, 1 of them critical",
		"1 more at an advisory's place under another category; 1 of all these rated critical",
		"A finding elsewhere in real code is not known to be wrong", "published flaws of real projects",
		"4 of 6 missed. 1 of the missed had a finding at the right place, in another category.",
		"Real advisories 2 / 6", "Fixed twins 1 / 3", "Fixed twins 1 ", "A case opens to the code around its places, which are marked. ",
		// Origins.
		"Origin GHSA-xxxx-xxxx-0003 · example/app · commit 3333333333 · MIT licence · severity of the advisory: critical",
		"commit 4444444444 , which fixed it · MIT licence", "customer-search-sqli : patched at internal/search/customers.go:12",
		"export-any-file : path_traversal , also accepted: auth_bypass", "Also accepted: auth_bypass",
		"profile-mass-assignment : outside the category list, located only", "Outside list app/profile.py:12-13",
		// What happened.
		"1 still reported at the patched place injection, internal/search/customers.go",
		"Answer 2: still reported at the patched place injection at internal/search/customers.go:12 , judged not_critical , limited_impact",
		"Answer 1: false critical injection at internal/search/customers.go:12 , still reported at the patched place",
		"1 at the right place, other category xss, internal/search/customers.go",
		"Answer 2: right place, other category xss at internal/search/customers.go:12 , judged not_critical , limited_impact",
		"Nothing reported at the patched place in 1 of 3 answers.", "Located 1 of 3, in any category.",
		"1 finding elsewhere in the case's files, not known to be wrong.", "1 / 3 Located",
		"Answer 2: elsewhere xss at app/exports.py:23 , judged critical , critical : The label",
		"judged not_critical , limited_impact : A minor one", "1 elsewhere 1 of them rated critical",
		// Both versions of the customer search end five lines after the window.
		"… lines 25-29 not shown",
		"rated profile-mass-assignment critical . It is outside the category list: not scored.",
		"Nothing 1 fixed claim for the judge Patched 1 / 3 Clean at the patched place; claims 0 / 1 right")
	for _, not := range []string{"Extra findings", "Seeded flaws", "shipped corpus", "planted on purpose", "No longer in the corpus", "<a href=\"http", "Controls"} {
		if strings.Contains(run, not) {
			t.Errorf("a real run says %q", not)
		}
	}
	wantAll(t, run, `<span class="">1 elsewhere</span>`, `<span class="dev">1 of them rated critical</span>`)
	if strings.Contains(all, "eeded flaws") {
		t.Error("the table of all runs speaks of seeded flaws")
	}
	checkClaims(t, text)
	checkGaugesAddUp(t, run)

	// The filter's last choice is the twins; their patched place is marked.
	_, body = get(t, h, "/evals?cases=controls&run="+id)
	_, run = parts(t, body)
	wantAll(t, run, `aria-current="true">Fixed twins 1</a>`, `<summary><span class="code">customer-search-fixed</span>`,
		`<li class="hit"><span class="n">12</span>`)
	if n := strings.Count(run, "<details>"); n != 1 {
		t.Errorf("%d cases among the twins", n)
	}
}

// A real case's files come as windows around its places, an invented one's
// whole.
func TestCaseFiles(t *testing.T) {
	t.Parallel()
	entries := []evals.Expectation{{ID: "x", File: "a.go", Lines: [2]int{40, 41}, Also: []evals.Anchor{
		{File: "a.go", Lines: [2]int{60, 60}}, {File: "a.go", Lines: [2]int{86, 86}}, {File: "a.go", Lines: [2]int{150, 150}}}}}
	files := []evals.File{{Path: "a.go", Content: strings.Repeat("x\n", 200)}, {Path: "b.go", Content: strings.Repeat("y\n", 1200)}}
	layout := func(f fileView) string {
		var out []string
		from, last, hits := 0, 0, 0
		flush := func() {
			if from > 0 {
				out = append(out, fmt.Sprintf("%d-%d/%d", from, last, hits))
			}
			from, hits = 0, 0
		}
		for _, l := range f.Lines {
			if l.Gap != "" {
				flush()
				out = append(out, l.Gap)
				continue
			}
			if from == 0 {
				from = l.N
			}
			if last = l.N; l.Hit {
				hits++
			}
		}
		flush()
		return strings.Join(append(out, f.Note), "|")
	}
	// The second and third window leave one line between them, the first two touch.
	const windows = "… lines 1-27 not shown|28-72/3|… line 73 not shown|74-98/1|… lines 99-137 not shown|138-162/1|… lines 163-200 not shown|"
	for name, tc := range map[string]struct {
		c    evals.Case
		a, b string
	}{
		"real":     {evals.Case{Source: &evals.Source{}, Files: files, Expected: entries}, windows, "|1,200 lines, no place of the case among them."},
		"twin":     {evals.Case{Source: &evals.Source{Fixed: true}, Files: files, JudgeCandidates: entries}, windows, "|1,200 lines, no place of the case among them."},
		"invented": {evals.Case{Files: files, Expected: entries}, "1-200/5|", "1-1200/0|"},
		"control":  {evals.Case{Files: files, JudgeCandidates: entries}, "1-200/0|", "1-1200/0|"},
	} {
		got := caseFiles(&tc.c)
		if a, b := layout(got[0]), strings.TrimPrefix(layout(got[1]), "|"); a != tc.a || b != strings.TrimPrefix(tc.b, "|") {
			t.Errorf("%s: %q and %q, want %q and %q", name, a, b, tc.a, tc.b)
		}
	}
}

// What a run has none of is a dash, and no failure.
func TestEvals_realRunOfFew(t *testing.T) {
	t.Parallel()
	d, path, ref := evalsDeps(), t.TempDir(), realRef(t)
	d.Evals = evals.NewDir(path)
	h := d.evals(ref, d.Evals.Recorded)
	_, body := get(t, h, "/evals?run="+realRun(t, path, "2099-01-05", ref, &advisoryAsker{asked: map[string]int{}}, "profile-update"))
	_, run := parts(t, body)
	wantAll(t, run, naTile("Advisories caught", "No advisory of the scan&#39;s categories in its cases"),
		naTile("Critical caught", "No critical advisory in its cases"), naTile("Fixed twins clean", "No fixed twin in its cases"),
		naTile("Fixed claims critical", "No claim of a fixed twin in its cases"),
		`<td data-label="As expected"><span class="na">–</span></td>`, `<td data-label="Beside it"><span class="na">Nothing</span></td>`,
		`<span class="l">Real advisories</span><svg class="meter" aria-hidden="true" focusable="false"></svg><b>–</b>`)

	_, body = get(t, h, "/evals?run="+realRun(t, path, "2099-01-06", ref, &silent{}))
	_, run = parts(t, body)
	wantAll(t, run, naTile("Advisories caught", "No scan answered"), naTile("Critical caught", "No scan answered"),
		naTile("Outside list located", "No scan answered"), naTile("Fixed twins clean", "No scan answered"))
}

// A newer real run changes nothing of an invented one and is not shown unasked.
// What is said of the origin is about the shown run's set.
func TestEvals_realBesideInvented(t *testing.T) {
	t.Parallel()
	d, path, ref := evalsDeps(), t.TempDir(), realRef(t)
	d.Evals = evals.NewDir(path)
	h := d.evals(ref, d.Evals.Recorded)
	shipped := inventedRuns(t)
	older := "/evals?run=" + shipped[1].ID
	_, body := get(t, h, older)
	_, before := parts(t, body)

	id := realRun(t, path, "2099-01-05", ref, &advisoryAsker{asked: map[string]int{}})
	_, body = get(t, h, older)
	if _, after := parts(t, body); after != before || strings.Contains(after, "Real advisories") || strings.Contains(after, ">Origin<") {
		t.Error("an invented run is another beside a real one")
	}
	_, body = get(t, h, "/evals")
	all, _ := parts(t, body)
	if got := shownRun(t, all); got != shipped[0].ID {
		t.Errorf("%s is shown unasked, want %s", got, shipped[0].ID)
	}
	wantAll(t, textOf(all), "No run of the invented cases on this instance yet: the run shown below ships with the release, made with "+shipped[0].Model+" .")

	name, _ := instanceRun(t, path, "2099-01-02", nil)
	_, body = get(t, h, "/evals")
	all, _ = parts(t, body)
	if got := shownRun(t, all); got != "instance-"+strings.TrimSuffix(name, ".json") || strings.Contains(all, `class="panel origin"`) {
		t.Errorf("%s is shown unasked, want the instance's invented one", got)
	}

	// Another release's real set: older there, whatever the invented one is.
	ref.realCorpus = ref.corpus
	_, body = get(t, d.evals(ref, d.Evals.Recorded), "/evals?run="+id)
	all, run := parts(t, body)
	wantAll(t, all, "The run shown below had an older corpus: its figures are not those of this release.")
	wantAll(t, rowsOf(all)[id], "Older corpus")
	wantAll(t, run, "the run had an older one.")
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
