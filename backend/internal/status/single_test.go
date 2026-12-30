package status

import (
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// singlePaths are the pages in github mode.
var singlePaths = []string{"/", "/findings", "/operations", "/cost", "/evals"}

var linkRE = regexp.MustCompile(`(?:href|action)="([^"]*)"`)

// evalCaseRE is an eval case's row up to the figures: the corpus' own names,
// texts and code, the same in both modes, some on "team notes".
var evalCaseRE = regexp.MustCompile(`(?s)<td class="flaw">.*?<td data-label="Caught">`)

// singleOf is d in github mode, on the rows of tm.
func singleOf(d Deps, tm *config.Team) Deps {
	single := *tm
	single.Forge = config.Forge{Kind: config.KindGitHub, BaseURL: "https://github.com"}
	single.ScanOnly = true
	d.Single, d.Teams, d.Disabled = &single, nil, nil
	d.BrowseURL = func(t *config.Team, project, repo, path, commit string, line int) string {
		return fmt.Sprintf("%s/%s/%s/blob/%s/%s#L%d", t.Forge.BaseURL, project, repo, commit, path, line)
	}
	return d
}

// neverReported makes the rows those of a scan-only team: no report PR, no
// finding posted in one, no mute.
func neverReported(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`UPDATE findings SET scan_pr_id = NULL, comment_id = NULL, reported_at = NULL`,
		`UPDATE findings SET status = '` + store.FindingCritical + `' WHERE status = '` + store.FindingMuted + `'`,
		`DELETE FROM pr_events`,
		`DELETE FROM prs`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
}

// singleDeps is the github mode on the preview's rows of payments, whose slug
// no page may show: repositories in every state, two of them off the list, a
// finding judged on the notes of its repository.
func singleDeps(t *testing.T) Deps {
	t.Helper()
	now := t0.In(time.Local)
	d := deps(t, nil, nil)
	d.Now = func() time.Time { return now }
	seedPreview(t, d, now)
	neverReported(t, d.DB)
	if _, err := d.DB.ExecContext(t.Context(), `UPDATE findings SET judge_reason = ? WHERE status = ?`,
		scan.ReasonTeamNotes, store.FindingNotCritical); err != nil {
		t.Fatal(err)
	}
	tm := alpha()
	tm.Slug = "payments"
	d = singleOf(d, tm)
	d.Repos = func(string) []store.RepoRef {
		return []store.RepoRef{{Project: "DATA", Repo: "runbooks"}, {Project: "PAY", Repo: "payment-api"}, {Project: "PAY", Repo: "fraud-rules"}}
	}
	return d
}

// mainOf is a page without its stylesheet, whose comments and selectors are
// one for both modes, and the Evals page without what evalCaseRE matches.
func mainOf(path, body string) string {
	head, rest, _ := strings.Cut(body, "<style>")
	_, main, _ := strings.Cut(rest, "</style>")
	if strings.HasPrefix(path, "/evals") {
		main = evalCaseRE.ReplaceAllString(main, "")
	}
	return head + main
}

func TestSingleNamesNoTeam(t *testing.T) {
	listed := singleDeps(t)
	unlisted, off := listed, listed
	unlisted.Repos = func(string) []store.RepoRef { return nil }
	tm := *listed.Single
	tm.SecurityScan = false
	off.Single = &tm
	for name, d := range map[string]Deps{"listed": listed, "not listed yet": unlisted, "scanning off": off} {
		t.Run(name, func(t *testing.T) {
			for _, path := range append(singlePaths, "/findings?state=all", "/evals?cases=critical") {
				res, body := get(t, Routes(d), path)
				if res.StatusCode != http.StatusOK {
					t.Fatalf("%s = %d", path, res.StatusCode)
				}
				main := mainOf(path, body)
				for _, not := range []string{"team", "payments"} {
					if i := strings.Index(strings.ToLower(main), not); i >= 0 {
						t.Errorf("%s says %q: %s", path, not, main[max(0, i-80):min(len(main), i+80)])
					}
				}
				for _, m := range linkRE.FindAllStringSubmatch(body, -1) {
					if strings.Contains(m[1], "team=") {
						t.Errorf("%s: %q has a team", path, m[1])
					}
				}
			}
		})
	}
}

func TestSingleWording(t *testing.T) {
	d := singleDeps(t)
	scans := page(t, d, "/")
	wantAll(t, scans, "<title>Scans\u2002·\u2002Maloney</title>", "<h1>All repositories</h1>",
		`<section class="now">
  <div class="hd">`, // nothing where the way back to the overview stands
		"By GitHub owner. Newest scan", `<b>PAY</b> 2 repositories, 5 not in the latest list</th>`,
		"are open in 3 repositories that are not in the latest list.",
		"Repository gone, archived or no longer listed", "; not in the latest repository list</span>",
		">Repository notes</span>",
		"Maloney scans once a day and stops at the first limit it reaches: 3 budget calls, 1 repository or $2.50.",
		"Counts only: finding texts are on the Findings page.")
	wantAll(t, page(t, d, "/findings?state=all"), "<title>Findings\u2002·\u2002Maloney</title>",
		"Per day: 3 budget calls, 1 repository, $2.50.", "Repository not in the latest list", `<span class="l2">Repository notes</span>`)
	wantAll(t, page(t, d, "/cost"), `title="Of the cost in the period"`)
	wantAll(t, page(t, d, "/evals"), "<b>Repository notes</b>")

	d.Repos = func(string) []store.RepoRef { return nil }
	wantAll(t, page(t, d, "/"), "A run lists the repositories first, so ones never scanned may be missing here.")
	d.Single.SecurityScan = false
	wantAll(t, page(t, d, "/"), "Scanning is off, so no new run starts.")
}

// prTalkRE matches a word on what a scan-only team never has, classRE the
// attributes left out before: a class may be called "mute".
var (
	prTalkRE = regexp.MustCompile(`(?i)\bPRs?\b|pull request|\breport(s|ed)?\b|\bmuted?\b|webhook|\bcomments?\b`)
	classRE  = regexp.MustCompile(`class="[^"]*"`)
)

func prTalk(path, body string) []string {
	return prTalkRE.FindAllString(classRE.ReplaceAllString(mainOf(path, body), ""), -1)
}

// The pages of a scan-only team say nothing of report PRs, mutes and the
// webhook, and show no column or tile that would stay empty.
func TestScanOnlyPages(t *testing.T) {
	d := singleDeps(t)
	// The Evals page is not of the team: "reported" there is the model's word.
	for _, path := range []string{"/", "/findings", "/findings?state=all", "/operations", "/cost"} {
		if got := prTalk(path, page(t, d, path)); len(got) > 0 {
			t.Errorf("%s says %q", path, got)
		}
	}
	// The same rows of a team that reports do, so the words are the right ones.
	reports := *d.Single
	reports.ScanOnly = false
	reporting := d
	reporting.Single = &reports
	for _, path := range []string{"/", "/findings", "/cost"} {
		if len(prTalk(path, page(t, reporting, path))) == 0 {
			t.Errorf("%s of a team that reports has none of the words", path)
		}
	}

	scans := page(t, d, "/")
	wantAll(t, scans, `<th scope="col">Open findings</th></tr></thead>`, " are open. <b>")
	if strings.Contains(scans, `class="pr"`) || strings.Contains(scans, "</span></td><td></td></tr>") {
		t.Error("the Scans tab still has the report column")
	}
	findings := page(t, d, "/findings")
	wantAll(t, findings, `<span class="pill ">Open</span>`, `title="Open now, whatever their age"`, "<h2>Critical by category</h2>",
		`<span class="l code">injection</span>`,
		`<a href="https://github.com/PAY/payment-api/blob/9f3c2a17b4e85d60/`+markFile+`#L1"`,
		markExplain, markAttack, markEvidence, markProof)
	if n := strings.Count(findings, "<h2>Fixed</h2>"); n != 1 {
		t.Errorf("Fixed stands %d times, want once", n)
	}
	if page(t, d, "/findings?state=muted") != findings {
		t.Error("state=muted is not the default list")
	}
}

// Without reports the critical findings themselves are what a figure over them
// is withheld for.
func TestScanOnlyTooFew(t *testing.T) {
	d := singleOf(deps(t, nil, nil), alpha())
	s := seeder{t: t, db: d.DB}
	s.reported("alpha", "acme", "api", "ssrf", store.FindingCritical, minReported-1, t0.Add(-time.Hour), time.Time{})
	s.call("alpha", t0.Format(time.DateOnly), store.CallScan, nano(1))
	for _, path := range []string{"/findings", "/cost"} {
		wantAll(t, page(t, d, path), "Fewer than 10 critical findings")
	}
	s.reported("alpha", "acme", "api", "ssrf", store.FindingCritical, 1, t0.Add(-time.Hour), time.Time{})
	wantAll(t, page(t, d, "/findings"), `<span class="l code">ssrf</span>`)
	wantAll(t, page(t, d, "/cost"), "10 critical")
}

// "/" is Scans, and every relative link of every page opens.
func TestSingleLinks(t *testing.T) {
	d := singleDeps(t)
	h := Routes(d)
	wantAll(t, page(t, d, "/"), `<nav class="nav" aria-label="Views"><a href="./" aria-current="page">Scans</a><a href="findings">Findings</a>`+
		`<a href="operations">Operations</a><a href="cost">Cost</a><a href="evals">Evals</a></nav>`, "<h2>Coverage</h2>", "<h2>Daily runs</h2>")
	wantAll(t, page(t, d, "/findings"), `<a href="findings?state=resolved#judged">Resolved</a>`,
		`<a href="findings?verdict=critical#judged">Critical</a>`, `<a href="findings#judged" aria-current="true">Open</a>`)
	wantAll(t, page(t, d, "/evals"), `<a href="./">Scans</a>`, `<a href="evals" aria-current="page">Evals</a></nav>`)
	seen := map[string]bool{}
	for _, path := range singlePaths {
		body := page(t, d, path)
		if n := strings.Count(body, `" aria-current="page">`); n != 1 {
			t.Errorf("%s: %d current tabs, want 1", path, n)
		}
		for _, m := range linkRE.FindAllStringSubmatch(body, -1) {
			to, _, _ := strings.Cut(strings.ReplaceAll(m[1], "&amp;", "&"), "#")
			if to = strings.TrimPrefix(to, "./"); seen[to] || strings.HasPrefix(to, "https://") || to == d.LogoutPath {
				continue
			}
			seen[to] = true
			if res, _ := get(t, h, "/"+to); res.StatusCode != http.StatusOK {
				t.Errorf("%s: %q = %d", path, m[1], res.StatusCode)
			}
		}
	}
}

// A team in the request changes nothing, whatever it names: a redirect to "./"
// would come back to Scans and so to itself.
func TestSingleIgnoresATeam(t *testing.T) {
	d := singleDeps(t)
	h := Routes(d)
	for _, path := range singlePaths {
		_, want := get(t, h, path)
		for _, query := range []string{"team=", "team=payments", "team=github", "team=nope", "team=%22%3E%3Cscript%3E"} {
			res, body := get(t, h, path+"?"+query)
			if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" || body != want {
				t.Errorf("%s?%s = %d to %q, or another page", path, query, res.StatusCode, res.Header.Get("Location"))
			}
		}
	}
}

// Before the first run there is nothing to show, and no row of the store to
// lean on: the tabs still open.
func TestSingleOnAnEmptyStore(t *testing.T) {
	d := singleOf(deps(t, nil, nil), alpha())
	for _, path := range singlePaths {
		res, body := get(t, Routes(d), path)
		checkHeaders(t, res, body, CSPForm, "'self'")
		if main := strings.ToLower(mainOf(path, body)); res.StatusCode != http.StatusOK || strings.Contains(main, "team") || strings.Contains(main, "alpha") {
			t.Errorf("%s = %d, or a team on it", path, res.StatusCode)
		}
	}
}

func TestSingleWithoutLogin(t *testing.T) {
	d := singleDeps(t)
	d.User = nil
	for _, path := range singlePaths {
		if res, body := get(t, Routes(d), path); res.StatusCode != http.StatusForbidden || strings.Contains(body, "payment") {
			t.Errorf("%s = %d without a login", path, res.StatusCode)
		}
	}
}
