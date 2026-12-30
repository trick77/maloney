package status

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

func TestOverview(t *testing.T) {
	beta := &config.Team{Slug: "beta", Model: "claude-x", Language: config.DE, Forge: config.Forge{BaseURL: "https://b.example"}}
	d := deps(t, []*config.Team{alpha(), beta}, map[string]string{
		"zeta":  "bitbucket.token_env: environment variable ZETA_TOKEN is not set",
		"gamma": "model: <script>alert(1)</script>",
	})
	seedAlpha(t, &d)
	d.Repos = func(team string) []store.RepoRef {
		if team == "alpha" {
			return []store.RepoRef{{Project: "PAY", Repo: "api"}, {Project: "PAY", Repo: "fresh"}}
		}
		return nil
	}
	body := page(t, d, "/")
	wantAll(t, body, "<title>Maloney</title>", "<h1>1 of 4 teams scan today</h1>", "Next run <b>tomorrow, 02:00</b>",
		`<span class="bad">2 critical findings</span> are open, in no open report PR. Two teams are disabled, the reason is in the table.`,
		`<a class="name" href="./?team=alpha">alpha</a>`, `<span class="pill on">Scanning on</span>`,
		`<span class="pill run">In progress</span>`, `1 <span class="of">/ 3</span>`, `<b>2</b>in no report PR`,
		// two listed; the three others scanned once are not the team's any more
		`<td class="num" data-label="Repositories">2</td>`,
		`<a class="name" href="./?team=beta">beta</a>`, `<span class="pill off">Scanning off</span>`,
		`<td class="num" data-label="Repositories"> <span class="of">Not listed yet</span></td>`,
		`<span class="name">gamma</span><span class="fault">model: &lt;script&gt;alert(1)&lt;/script&gt;</span>`,
		`<span class="pill bad">Disabled</span>`, "ZETA_TOKEN is not set",
		"Per team and day: 3 budget calls, 1 repository, $2.50. Rendered Dec 14, 10:00, times in UTC. Counts only")
	if strings.Contains(body, "<script") || strings.Contains(body, "team=gamma") {
		t.Error("a script or a link to a disabled team")
	}
	wantAll(t, body, `<nav class="nav" aria-label="Views"><a href="./" aria-current="page">Teams</a><a href="evals">Evals</a></nav>`)
	order := []string{">alpha<", ">beta<", ">gamma<", ">zeta<"}
	for i := 1; i < len(order); i++ {
		if strings.Index(body, order[i-1]) > strings.Index(body, order[i]) {
			t.Errorf("%s after %s", order[i-1], order[i])
		}
	}
}

func TestOverviewHeadline(t *testing.T) {
	for want, c := range map[string][2]int{"No teams yet": {0, 0}, "No team scans today": {0, 3}, "All 3 teams scan today": {3, 3},
		"1 of 1 team scans today": {1, 1}, "2 of 3 teams scan today": {2, 3}} {
		if got := overviewHeadline(c[0], c[1]); got != want {
			t.Errorf("%v: %q, want %q", c, got, want)
		}
	}
}

// What is open and where it waits, on the overview and the team's pages.
func TestCriticalInReportPRs(t *testing.T) {
	d, s := statsDeps(t)
	one := s.flaw(1, store.FindingCritical, "critical", t0, store.Finding{Headline: "one"})
	two := s.flaw(1, store.FindingCritical, "critical", t0, store.Finding{Headline: "two"})
	s.inPR(t0, one)
	wantAll(t, page(t, d, "/"), "<b>2</b>open, 1 in 1 report PR</span>")
	wantAll(t, page(t, d, "/?team=alpha"), `<span class="bad">2 critical findings</span> are open, 1 of them in 1 report PR.`)
	s.must(store.MarkReported(t.Context(), s.db, two, 1, 501, t0))
	wantAll(t, page(t, d, "/"), "<b>2</b>in 1 report PR</span>", `<span class="bad">2 critical findings</span> wait in 1 report PR.`)
	wantAll(t, page(t, d, "/findings?team=alpha"), `<span class="bad">2 critical findings</span> wait in 1 report PR.`)
}

func TestCriticalLede(t *testing.T) {
	for want, f := range map[string]store.OpenCriticalFigures{
		"No critical finding is open.":                      {},
		"2 critical findings wait in 1 report PR.":          {N: 2, InPRs: 2, PRs: 1},
		"1 critical finding is open, in no open report PR.": {N: 1},
		"1 critical finding is open, in no open report PR. 3 more are open in 1 repository that is not in its team's latest list.": {N: 1,
			LeftOut: 3, LeftOutRepos: 1},
		"No critical finding is open in a listed repository. 1 is open in 1 repository that is not in its team's latest list.": {
			LeftOut: 1, LeftOutRepos: 1},
	} {
		got := ""
		for _, s := range criticalLede(f, withTeams, true) {
			got += s.Text
		}
		if got != want {
			t.Errorf("%+v: %q, want %q", f, got, want)
		}
	}
}

func TestTodaysRun(t *testing.T) {
	d, s := statsDeps(t)
	s.day("alpha", "2026-12-13", t0.Add(-32*time.Hour), store.DayBudgetSpent, t0.Add(-30*time.Hour))
	run := func(text string) string {
		return `<td data-label="Today's run"><span class="na">` + text + `</span></td>`
	}
	wantAll(t, page(t, d, "/"), run("None"))
	d.Now = func() time.Time { return t0.Add(-9 * time.Hour) }
	wantAll(t, page(t, d, "/"), run("Not started yet"))
	d.Now = func() time.Time { return t0.Add(-24 * time.Hour) }
	wantAll(t, page(t, d, "/"), `<td data-label="Today's run"><span class="pill ">Budget spent</span></td>`)
}

func TestNoTeams(t *testing.T) {
	d := deps(t, nil, nil)
	if body := page(t, d, "/"); !strings.Contains(body, "No teams are configured.") || strings.Contains(body, "Next run") {
		t.Errorf("no empty state: %s", body)
	}
}

// A page shows its team alone, and its links keep to it.
func TestOneTeamPerPage(t *testing.T) {
	beta := alpha()
	beta.Slug = "beta"
	d := deps(t, []*config.Team{alpha(), beta}, map[string]string{"gamma": "model: unknown"})
	seedAlpha(t, &d)
	seedCosts(seeder{t: t, db: d.DB}, "beta")
	for _, path := range tabPaths {
		body := page(t, d, path)
		_, main, _ := strings.Cut(body, "</style>")
		if !strings.Contains(main, "<h1>alpha</h1>") || strings.Contains(main, "beta") || strings.Contains(main, "gamma") {
			t.Errorf("%s: not alpha alone", path)
		}
		for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(main, -1) {
			if !strings.Contains(m[1], "team=alpha") && m[1] != "./" && m[1] != "evals" && !strings.HasPrefix(m[1], "https://") {
				t.Errorf("%s: %q loses the team", path, m[1])
			}
		}
	}
}

// A team the page cannot show leads to the overview, whatever the tab; the
// name asked for is not echoed.
func TestUnknownTeamLeadsToTheOverview(t *testing.T) {
	d := deps(t, []*config.Team{alpha()}, map[string]string{"gamma": "model: unknown"})
	h := Routes(d)
	for _, query := range []string{"team=nope", "team=gamma", "team=ALPHA", "team=%22%3E%3Cscript%3E", "team=x%27+OR+1%3D1--", "team=&state=all", ""} {
		for _, path := range []string{"/", "/findings", "/cost", "/operations"} {
			res, body := get(t, h, path+"?"+query)
			if path == "/" && (query == "" || strings.HasPrefix(query, "team=&")) {
				if res.StatusCode != http.StatusOK || !strings.Contains(body, "<h2>Teams</h2>") {
					t.Errorf("/?%s = %d, want the overview", query, res.StatusCode)
				}
				continue
			}
			if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "./" || body != "" {
				t.Errorf("%s?%s = %d to %q: %s", path, query, res.StatusCode, res.Header.Get("Location"), body)
			}
		}
	}
}

// What the owner ruled out of every page: a model's name, the report language,
// "scan day", a style attribute, a script, and a label that starts small.
func TestEveryPagesWording(t *testing.T) {
	d := deps(t, []*config.Team{alpha()}, map[string]string{"gamma": "webhook_secret_env: X is empty"})
	d.Teams[0].Language = config.DE
	seedCosts(seeder{t: t, db: d.DB}, "alpha")
	seedAlpha(t, &d)
	seeder{t: t, db: d.DB}.reported("alpha", "PAY", "legacy", "xss", store.FindingCritical, minReported, t0, t0)
	label := regexp.MustCompile(`<(?:th scope="col"[^>]*|dt|h1|h2|summary|p class="cap"|span class="pill[^"]*"[^>]*|span class="l[^c"]*"|dd class="n"|span class="pc"|span class="ex"|span class="na")>([a-z][^<]*)<`)
	for _, path := range append([]string{"/"}, tabPaths...) {
		res, body := get(t, Routes(d), path)
		checkHeaders(t, res, prLinkRE.ReplaceAllString(body, "<a"), CSPForm, "'self'")
		_, main, _ := strings.Cut(body, "</style>")
		for _, not := range []string{"gpt-5.5", "listed</span>", "unlisted", "German", "By model", "list rate"} {
			if strings.Contains(main, not) {
				t.Errorf("%s shows %q", path, not)
			}
		}
		if strings.Contains(strings.ToLower(main), "scan day") {
			t.Errorf("%s says scan day", path)
		}
		for _, m := range label.FindAllStringSubmatch(main, -1) {
			if m[1] != "alpha" && m[1] != "xss" {
				t.Errorf("%s: the label %q starts small", path, m[1])
			}
		}
	}
}
