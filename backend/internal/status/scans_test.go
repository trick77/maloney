package status

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

func TestScansPage(t *testing.T) {
	d := deps(t, []*config.Team{alpha()}, nil)
	seedAlpha(t, &d)
	body := page(t, d, "/?team=alpha")
	wantAll(t, body,
		// title area
		`<a class="crumb" href="./">All teams</a>`, `<h1>alpha</h1>`, `<span class="pill on">Scanning on</span>`,
		`<span title="In 16h, 2026-12-15 02:00 UTC">Next run <b>tomorrow, 02:00</b></span>`,
		`<p><b>1 of 4</b> repositories is read in full, 1 in part, 2 not at all. <span class="bad">2 critical findings</span> are open, in no open report PR.</p>`,
		// coverage
		`<li><svg class="cov full" aria-hidden="true" focusable="false"><rect width="100%" height="100%"/></svg><span class="nm">api</span><span class="pc">All read</span></li>`,
		`<svg class="cov run" aria-hidden="true" focusable="false"><rect width="30.00%" height="100%"/></svg><span class="nm">web</span><span class="pc">30%, reading now</span>`,
		`<svg class="cov " aria-hidden="true" focusable="false"></svg><span class="nm">monorepo</span><span class="pc">Not read</span>`,
		`<b>42 of 100</b> files read in the three repositories scanned so far. The size of the other one is not known yet.`,
		// two projects: a row each
		"By Bitbucket project. Newest scan of each",
		`<tr class="grp"><th scope="rowgroup"><b>OPS</b> 1 repository</th><td>Nothing read yet</td><td></td><td></td><td><span class="na">None</span></td><td></td></tr>`,
		`<b>PAY</b> 3 repositories</th><td>42 of 100 files, 42%</td><td></td><td></td><td><span class="cnt"><span class="crit" title="Judged critical"><b>2</b>critical</span>`,
		// repositories: every state
		`<span class="pill on">Completed</span><span class="l2">Scanned again after a new commit, once the report PR is closed</span>`,
		`<span class="pill bad">Abandoned</span>`, `<span class="pill warn">Too large</span>`,
		`<span class="l2">12 of 40 files, 30%</span>`, `<span class="l2">All 30 files</span>`,
		`<span class="pill run">Running</span><span class="l2">Being read now, stays on this commit</span>`,
		`<span title="2026-12-14 09:35 UTC">25 min ago</span><span class="l2 code" title="main">deadbeefca</span>`,
		`<span title="2026-12-14 07:00 UTC">Today, 07:00</span>`, `<span title="2026-12-12 09:00 UTC">Dec 12</span>`,
		`<td class="found"><span class="cnt"><span class="crit" title="Judged critical"><b>2</b>critical</span>`+
			`<span class="" title="Judged real but not critical"><b>4</b>not critical</span></span></td>`,
		`<a href="https://bitbucket.example.com/bb/projects/PAY/repos/api/pull-requests/42/overview" rel="noopener noreferrer">PR #42</a>`,
		`<td class="pr"><span class="opening">Opening</span></td>`,
		// daily runs
		"stops at the first limit it reaches: 3 budget calls, 1 repository or $2.50.",
		// today: the running scan's one unpriced call, no cost to show
		`<tr><th scope="row" title="Started 2026-12-14 02:00 UTC">Today</th><td class="end"><span class="pill run">In progress</span><span class="ex">Scanning now</span></td>`+
			`<td class="num budget">1 <span class="of">of 3</span></td><td class="num calls">1</td><td class="num cost">–<span class="un">&#43; 1 unpriced</span></td></tr>`,
		`<th scope="row" title="Started 2026-12-13 02:00 UTC, finished 2026-12-13 04:00 UTC">Dec 13</th><td class="end"><span class="pill ">Budget spent</span>`,
		`<td class="num budget">2 <span class="of">of 3</span></td><td class="num calls">3</td><td class="num cost">$1.75<span class="un">&#43; 1 unpriced</span></td>`,
		`<span class="pill bad">Failed</span><span class="ex">An error ended the run; the log says which</span>`,
		"Rendered Dec 14, 10:00, times in UTC. Counts only: finding texts are on a team&#39;s Findings page. Version 1.2.3.")
	// The limits stand beside the daily runs, not at the foot too.
	if strings.Contains(body, "Per team and day") || strings.Contains(body, `class="older"`) {
		t.Error("limits said twice, or days folded that are not there")
	}
	// By project, then name.
	_, table, _ := strings.Cut(body, `class="t repos"`)
	order := []string{">monorepo<", ">api<", ">legacy<", ">web<"}
	for i := 1; i < len(order); i++ {
		if strings.Index(table, order[i-1]) > strings.Index(table, order[i]) {
			t.Errorf("%s after %s", order[i-1], order[i])
		}
	}
}

// A repository's row and its project's sum count what is open now, as the
// headline does: not the fixed, muted or unjudged ones.
func TestRepositoriesCountOpenFindings(t *testing.T) {
	d, s := listDeps(t)
	s.completed("alpha", "OPS", "tools", "", 10, 0, t0)
	web := s.running("alpha", "PAY", "web", "c", 40, 10, 0, t0.Add(-time.Hour), t0)
	s.findings(web, "alpha", "PAY", "web", store.FindingUnjudged, 3)
	s.findings(web, "alpha", "PAY", "web", store.FindingNotCritical, 2)
	body := page(t, d, "/?team=alpha")
	open := func(critical, notCritical string) string {
		return `<span class="cnt"><span class="crit" title="Judged critical"><b>` + critical + `</b>critical</span>` +
			`<span class="" title="Judged real but not critical"><b>` + notCritical + `</b>not critical</span></span></td>`
	}
	wantAll(t, body, `<span class="bad">1 critical finding</span> waits in 1 report PR.`, "the findings open now",
		"<td>"+open("1", "3"), `<td class="found">`+open("1", "1"),
		`<td class="found"><span class="cnt"><span class="" title="Judged real but not critical"><b>2</b>not critical</span></span></td>`)
	for _, not := range []string{"</b>unjudged", "</b>muted", "fixed ones"} {
		if strings.Contains(body, not) {
			t.Errorf("the open findings say %q", not)
		}
	}
}

// One project needs no row of its own: the hint names it.
func TestOneProjectIsFlat(t *testing.T) {
	d, s := statsDeps(t)
	s.completed("alpha", "PAY", "api", "", 10, 0, t0.Add(-time.Hour))
	// The forge compares keys without case: no second project.
	d.Repos = func(string) []store.RepoRef {
		return []store.RepoRef{{Project: "PAY", Repo: "api"}, {Project: "pay", Repo: "web"}}
	}
	body := page(t, d, "/?team=alpha")
	wantAll(t, body, `All in Bitbucket project <span class="code">PAY</span>. Newest scan`, `<span class="name">web</span>`)
	if strings.Contains(body, `class="grp"`) {
		t.Error("a group row for the only project")
	}
	d.Repos = func(string) []store.RepoRef {
		return []store.RepoRef{{Project: "PAY", Repo: "api"}, {Project: "octo", Repo: "web"}}
	}
	body = page(t, d, "/?team=alpha")
	wantAll(t, body, "By Bitbucket project.", `<b>octo</b> 1 repository</th>`, `<b>PAY</b> 1 repository</th><td>All 10 files</td>`)
	if n := strings.Count(body, `class="grp"`); n != 2 {
		t.Errorf("%d group rows, want 2", n)
	}
}

// A repository whose newest scan had team notes says so, no other does.
func TestTeamNotesMarker(t *testing.T) {
	d, s := statsDeps(t)
	s.completed("alpha", "PAY", "api", "", 10, 0, t0.Add(-time.Hour))
	noted := newScan("alpha", "PAY", "web", "c1", 5)
	noted.TeamNotes = true
	_, err := store.InsertScan(t.Context(), s.db, noted, t0.Add(-time.Hour))
	s.must(err)
	const marker = `<span class="l2" title="The newest scan read .maloney/context.md">Team notes</span>`
	body := page(t, d, "/?team=alpha")
	wantAll(t, body, `<span class="name">web</span>`+marker, `<span class="name">api</span></th>`)
	if n := strings.Count(body, "Team notes"); n != 1 {
		t.Errorf("%d markers, want 1", n)
	}
}

// Up to 30 repositories have a coverage cell each, more are three counts.
func TestCoverageOfManyRepositories(t *testing.T) {
	d, s := statsDeps(t)
	var refs []store.RepoRef
	for i := range maxCoverCells {
		refs = append(refs, store.RepoRef{Project: "PAY", Repo: fmt.Sprintf("repo-%02d", i)})
	}
	d.Repos = func(string) []store.RepoRef { return refs }
	s.completed("alpha", "PAY", "repo-00", "", 1300, 0, t0.Add(-time.Hour))
	s.completed("alpha", "PAY", "repo-01", "", 1200, 0, t0.Add(-time.Hour))
	s.running("alpha", "PAY", "repo-02", "c", 1000, 100, 0, t0.Add(-time.Hour), t0)
	body := page(t, d, "/?team=alpha")
	if n := strings.Count(body, `<span class="nm">`); n != maxCoverCells {
		t.Errorf("%d cells, want one per repository", n)
	}
	wantAll(t, body, "<b>2,600 of 3,500</b> files read in the three repositories scanned so far. The size of the other 27 is not known yet.",
		`<span class="pc">10%</span>`)

	refs = append(refs, store.RepoRef{Project: "PAY", Repo: "one-more"})
	body = page(t, d, "/?team=alpha")
	if n := strings.Count(body, `<span class="nm">`); n != 3 {
		t.Errorf("%d cells, want 3", n)
	}
	wantAll(t, body, `<rect width="6.45%" height="100%"/></svg><span class="nm">2 repositories</span><span class="pc">Read in full</span>`,
		`<span class="nm">1 repository</span><span class="pc">Read in part</span>`,
		`<span class="nm">28 repositories</span><span class="pc">Not read</span>`,
		"<b>2 of 31</b> repositories are read in full, 1 in part, 28 not at all.", `<span class="name">one-more</span>`)
}

func TestReading(t *testing.T) {
	scan := func(status string, scanned, skipped, total int) teamRepo {
		return teamRepo{Status: &store.RepoStatus{LastScan: store.ScanSummary{Status: status, FilesScanned: scanned,
			FilesSkipped: skipped, FilesTotal: total}}}
	}
	// Files read before and not changed since count as read.
	again := func(status string, unchanged, scanned, total int) teamRepo {
		r := scan(status, scanned, 0, total)
		r.Status.LastScan.FilesUnchanged = unchanged
		return r
	}
	for name, c := range map[string]struct {
		repo         teamRepo
		files, class string
		width        string
	}{
		"never scanned": {teamRepo{}, "Nothing read yet", "", ""},
		"too large":     {scan(store.ScanTooLarge, 0, 0, 0), "Nothing read yet", "", ""},
		"running":       {scan(store.ScanRunning, 200, 12, 640), "212 of 640 files, 33%", "run", "33.12%"},
		"just started":  {scan(store.ScanRunning, 0, 0, 640), "Nothing read yet", "run", ""},
		// Neither rounds to an end it has not reached.
		"almost all": {scan(store.ScanAbandoned, 1999, 0, 2000), "1,999 of 2,000 files, 99%", "", "99.95%"},
		"hardly any": {scan(store.ScanAbandoned, 1, 0, 2000), "1 of 2,000 files, 1%", "", "0.05%"},
		"all":        {scan(store.ScanCompleted, 300, 18, 318), "All 318 files", "full", "100%"},
		"one file":   {scan(store.ScanCompleted, 1, 0, 1), "All 1 file", "full", "100%"},
		"no file":    {scan(store.ScanCompleted, 0, 0, 0), "No file to read", "full", "100%"},
		"some again": {again(store.ScanRunning, 30, 5, 10), "35 of 40 files, 87%", "run", "87.50%"},
		"all again":  {again(store.ScanCompleted, 30, 10, 10), "All 40 files", "full", "100%"},
		"none again": {again(store.ScanCompleted, 40, 0, 0), "All 40 files", "full", "100%"},
	} {
		r := readingOf(c.repo)
		if got := r.files(); got != c.files {
			t.Errorf("%s: %q, want %q", name, got, c.files)
		}
		if b := r.bar(); b.Class != c.class || b.Width != c.width {
			t.Errorf("%s: bar %q %q, want %q %q", name, b.Class, b.Width, c.class, c.width)
		}
	}
	if got := sumOf([]reading{{Done: 5, Total: 5}, {}}); got != "5 of 5 known files" {
		t.Errorf("a project with an unscanned repository = %q", got)
	}
	if got := sumOf([]reading{{Done: 5, Total: 5, Client: 1}, {Done: 2, Total: 2, Client: 1}}); got != "All 7 files, 2 client files left out" {
		t.Errorf("a project with client files left out = %q", got)
	}
}

func TestCoverLede(t *testing.T) {
	full, part, none := reading{Done: 1, Total: 1}, reading{Done: 1, Total: 2}, reading{}
	for want, reads := range map[string][]reading{
		"": nil,
		"1 of 3 repositories is read in full, 1 in part, 1 not at all. ": {full, part, none},
		"2 of 3 repositories are read in full, 1 in part. ":              {full, full, part},
		"0 of 1 repository are read in full, 1 not at all. ":             {none},
		"All 2 repositories are read in full. ":                          {full, full},
		"All 1 repository is read in full. ":                             {full},
	} {
		got := ""
		for _, s := range coverLede(reads) {
			got += s.Text
		}
		if got != want {
			t.Errorf("%v: %q, want %q", reads, got, want)
		}
	}
}

// The newest 7 days show, up to 7 older ones are folded away without a script.
func TestDailyRunsFold(t *testing.T) {
	d, s := statsDeps(t)
	add := func(from, to int) {
		for i := from; i < to; i++ {
			at := t0.AddDate(0, 0, -i)
			s.day("alpha", at.Format(time.DateOnly), at, store.DayBudgetSpent, at)
		}
	}
	split := func() (shown, folded string) {
		t.Helper()
		_, days, _ := strings.Cut(page(t, d, "/?team=alpha"), `class="t days"`)
		shown, folded, _ = strings.Cut(days, "<details")
		return shown, folded
	}
	const row = "Budget spent"
	add(0, dayFold)
	if shown, folded := split(); strings.Count(shown, row) != dayFold || folded != "" {
		t.Errorf("%d days: %d shown, %q folded", dayFold, strings.Count(shown, row), folded)
	}
	add(dayFold, dayFold+1)
	if _, folded := split(); !strings.Contains(folded, "<summary>Show 1 older day</summary>") {
		t.Errorf("one more: %s", folded)
	}
	add(dayFold+1, DayLimit+3)
	shown, folded := split()
	if strings.Count(shown, row) != dayFold || strings.Count(folded, row) != DayLimit-dayFold ||
		!strings.Contains(folded, "<summary>Show 7 older days</summary>") {
		t.Errorf("%d shown, %d folded", strings.Count(shown, row), strings.Count(folded, row))
	}
	if !strings.Contains(shown, ">Today<") || !strings.Contains(shown, ">Dec 8<") || !strings.Contains(folded, ">Dec 7<") {
		t.Error("not the newest days first")
	}
}

// A repo the team holds but never scanned shows as such, once; a scanned
// one keeps its scan row whatever the spelling Repos gives.
func TestNotScannedYet(t *testing.T) {
	d := deps(t, []*config.Team{alpha()}, nil)
	s := seeder{t: t, db: d.DB}
	s.ended("alpha", "PAY", "api", "a1b2c3d4e5f60718", store.ScanCompleted, "", t0.Add(-31*time.Hour), t0.Add(-3*time.Hour))
	s.ended("alpha", "OPS", "gone", "0123456789", store.ScanAbandoned, store.EndTooManyFailures, t0.Add(-4*time.Hour), t0.Add(-4*time.Hour))
	var refs []store.RepoRef
	d.Repos = func(string) []store.RepoRef { return refs }
	const notListed = "ones never scanned may be missing here"
	if body := page(t, d, "/?team=alpha"); !strings.Contains(body, notListed) || strings.Contains(body, "Not scanned yet") {
		t.Error("before a run listed the repositories the page does not say that some may be missing")
	}
	refs = []store.RepoRef{{Project: "pay", Repo: "API"}, {Project: "PAY", Repo: "fresh"}, {Project: "PAY", Repo: "fresh"}}
	body := page(t, d, "/?team=alpha")
	if n := strings.Count(body, "Not scanned yet"); n != 1 {
		t.Errorf("not scanned yet shown %d times, want once (PAY/fresh)", n)
	}
	wantAll(t, body, `<span class="name">fresh</span>`, "Waiting for its turn", `<td class="when"><span class="na">None</span></td>`,
		"Too many failures in a row; not in the team&#39;s latest repository list")
	if strings.Count(body, `<span class="name">api</span>`) != 1 || strings.Contains(body, `<span class="name">API</span>`) {
		t.Error("PAY/api listed again under Repos' spelling")
	}
	if strings.Contains(body, notListed) {
		t.Error("listed, and said to be missing")
	}
}

// A repository the team gave up keeps its row and is in no figure, once a run
// has listed the team's repositories; before that nobody knows, and all count.
func TestRepositoriesNoLongerHeld(t *testing.T) {
	d, s := statsDeps(t)
	s.completed("alpha", "PAY", "api", "", 100, 0, t0.Add(-3*time.Hour))
	deleted := s.running("alpha", "PAY", "deleted", "c", 200, 40, 0, t0.Add(-50*time.Hour), t0.Add(-49*time.Hour))
	s.findings(deleted, "alpha", "PAY", "deleted", store.FindingNotCritical, 3)
	s.must(store.EndScan(t.Context(), s.db, deleted, store.ScanAbandoned, store.EndRepoGone, t0.Add(-49*time.Hour)))
	s.completed("alpha", "OPS", "moved", "", 50, 0, t0.Add(-4*time.Hour))
	var refs []store.RepoRef
	d.Repos = func(string) []store.RepoRef { return refs }

	const repositories = `<td class="num" data-label="Repositories">`
	wantAll(t, page(t, d, "/?team=alpha"), "<b>2 of 3</b> repositories are read in full, 1 in part.",
		`<span class="nm">deleted</span><span class="pc">20%</span>`, "<b>190 of 350</b> files read in the three repositories",
		`<b>PAY</b> 2 repositories</th><td>140 of 300 files, 46%</td>`, `<b>OPS</b> 1 repository</th><td>All 50 files</td>`)
	wantAll(t, page(t, d, "/"), repositories+`3 <span class="of">scanned</span></td>`)

	refs = []store.RepoRef{{Project: "PAY", Repo: "api"}, {Project: "PAY", Repo: "fresh"}}
	body := page(t, d, "/?team=alpha")
	wantAll(t, body, "<b>1 of 2</b> repositories is read in full, 1 not at all.", "<b>100 of 100</b> files read in the one repository",
		`<b>PAY</b> 2 repositories, 1 not in the latest list</th><td>100 of 100 known files</td><td></td><td></td><td><span class="na">None</span></td>`,
		`<b>OPS</b> 0 repositories, 1 not in the latest list</th><td></td>`,
		// the rows stay, with what they had
		`<span class="name">deleted</span>`, `<span class="l2">40 of 200 files, 20%</span>`, `<b>3</b>not critical`,
		`<span class="name">moved</span>`, "Not in the team&#39;s latest repository list")
	for _, not := range []string{`<span class="nm">deleted</span>`, `<span class="nm">moved</span>`} {
		if strings.Contains(body, not) {
			t.Errorf("a coverage cell for a repository given up: %s", not)
		}
	}
	wantAll(t, page(t, d, "/"), repositories+`2</td>`)

	// None left: no coverage, the rows still there.
	refs = []store.RepoRef{}
	body = page(t, d, "/?team=alpha")
	wantAll(t, body, "<p>No critical finding is open.</p>", `<span class="name">api</span>`)
	if strings.Contains(body, "<h2>Coverage</h2>") {
		t.Error("coverage of no repository")
	}
	wantAll(t, page(t, d, "/"), repositories+`0</td>`)
}

// A project the forge failed to list keeps its repositories in every figure, as
// if it had been listed; one missing in a project that was listed is given up.
// The next good listing decides again.
func TestRepositoriesOfAnUnlistedProject(t *testing.T) {
	d, s := statsDeps(t)
	for _, r := range [][2]string{{"PAY", "api"}, {"PAY", "deleted"}, {"OPS", "infra"}} {
		s.completed("alpha", r[0], r[1], "", 100, 0, t0.Add(-3*time.Hour))
	}
	s.reported("alpha", "PAY", "deleted", "xss", store.FindingCritical, 2, t0, time.Time{})
	s.reported("alpha", "OPS", "infra", "xss", store.FindingCritical, 1, t0, time.Time{})
	s.prRun("alpha", "OPS", "infra", 7, t0.Add(-48*time.Hour))
	refs, unlisted := []store.RepoRef{{Project: "PAY", Repo: "api"}}, []string{"ops"}
	d.Repos = func(string) []store.RepoRef { return refs }
	d.Unlisted = func(string) []string { return unlisted }

	const repositories, scanned = `<td class="num" data-label="Repositories">`, "Repositories scanned"
	const gone, note = "ot in the team&#39;s latest repository list", "Repository not in the team&#39;s latest list"
	held := func() {
		t.Helper()
		body := page(t, d, "/?team=alpha")
		wantAll(t, body, "<b>All 2</b> repositories are read in full.", `<span class="bad">1 critical finding</span> is open`,
			`<span class="nm">infra</span><span class="pc">All read</span>`, "<b>200 of 200</b> files read",
			`<b>OPS</b> 1 repository</th><td>All 100 files</td><td></td><td></td><td><span class="cnt"><span class="crit" title="Judged critical"><b>1</b>`,
			`<b>PAY</b> 1 repository, 1 not in the latest list</th>`)
		if n := strings.Count(body, gone); n != 1 || strings.Contains(body, `<span class="nm">deleted</span>`) {
			t.Errorf("%d repositories said to be given up, want the deleted one alone", n)
		}
		wantAll(t, page(t, d, "/"), repositories+`2</td>`, "<b>1</b>in no report PR",
			`<span class="l2">2 more in 1 repository not in the latest list</span>`)
		body = page(t, d, "/findings?team=alpha")
		wantAll(t, body, tileOf("Critical", "1"), tileOf("Oldest open", "2d"))
		if n := strings.Count(body, note); n != 2 {
			t.Errorf("%d findings of repositories given up, want the deleted one's 2", n)
		}
		wantAll(t, page(t, d, "/operations?team=alpha"), tileOf(scanned, `2<span class="of"> of 2</span>`))
	}
	held()
	// Listed again, it is all the same.
	refs, unlisted = append(refs, store.RepoRef{Project: "OPS", Repo: "infra"}), nil
	held()

	// Listed again without the repository: now it is known to be gone.
	refs = refs[:1]
	wantAll(t, page(t, d, "/?team=alpha"), "<b>All 1</b> repository is read in full.",
		"No critical finding is open in a listed repository. <b>3</b> are open in 2 repositories that are not in their team&#39;s latest list.",
		`<b>OPS</b> 0 repositories, 1 not in the latest list</th>`)
	wantAll(t, page(t, d, "/"), repositories+`1</td>`)
	wantAll(t, page(t, d, "/operations?team=alpha"), tileOf(scanned, `1<span class="of"> of 1</span>`))
}

// Every state of a repository says what happens next, as the runner does it.
func TestRepoState(t *testing.T) {
	pr := &store.PR{}
	cut, moved, failures, gone, branch := store.EndChunkLimit, store.EndHeadMoved, store.EndTooManyFailures, store.EndRepoGone,
		store.EndBranchGone
	scan := func(status string, reason *string) store.ScanSummary {
		return store.ScanSummary{Status: status, EndReason: reason, FilesScanned: 4, FilesSkipped: 1, FilesTotal: 1210}
	}
	failing := scan(store.ScanRunning, nil)
	failing.FailedAttempts = 2
	for _, c := range []struct {
		scan        store.ScanSummary
		pr          *store.PR
		off, live   bool
		gone        bool
		text, class string
		next        string
	}{
		{scan: scan(store.ScanRunning, nil), live: true, text: "Running", class: "run", next: "Being read now, stays on this commit"},
		{scan: scan(store.ScanRunning, nil), text: "Running", class: "run", next: "Continues with the next run, on this commit"},
		{scan: scan(store.ScanRunning, nil), off: true, text: "Running", class: "run", next: "On hold while scanning is off"},
		{scan: failing, text: "Running", class: "run", next: "Continues with the next run, on this commit; the last 2 attempts failed"},
		{scan: scan(store.ScanCompleted, nil), text: "Completed", class: "on", next: "Scanned again after a new commit"},
		{scan: scan(store.ScanCompleted, nil), pr: pr, text: "Completed", class: "on",
			next: "Scanned again after a new commit, once the report PR is closed"},
		{scan: scan(store.ScanCompleted, nil), off: true, text: "Completed", class: "on"},
		{scan: scan(store.ScanCompleted, nil), gone: true, text: "Completed", class: "on", next: "Not in the team's latest repository list"},
		{scan: scan(store.ScanCompleted, &cut), text: "Chunk limit", class: "warn", next: "Completed early, 1,205 files still unread; the next scan goes on with them"},
		{scan: scan(store.ScanCompleted, &cut), pr: pr, text: "Chunk limit", class: "warn",
			next: "Completed early, 1,205 files still unread; the next scan goes on with them, once the report PR is closed"},
		{scan: scan(store.ScanAbandoned, &moved), text: "Abandoned", class: "bad", next: "Its commit is gone, a scan of the newer one took over"},
		{scan: scan(store.ScanAbandoned, &failures), text: "Abandoned", class: "bad",
			next: "Too many failures in a row; starts over when its turn comes"},
		{scan: scan(store.ScanAbandoned, &failures), off: true, text: "Abandoned", class: "bad", next: "Too many failures in a row"},
		{scan: scan(store.ScanAbandoned, &gone), gone: true, text: "Abandoned", class: "bad",
			next: "Repository gone, archived or no longer the team's"},
		{scan: scan(store.ScanAbandoned, &branch), text: "Abandoned", class: "bad",
			next: "The scanned branch is gone; starts over on the default branch"},
		{scan: scan(store.ScanTooLarge, nil), text: "Too large", class: "warn",
			next: "Over the clone size limit; tried again after a new commit"},
	} {
		r := teamRepo{Status: &store.RepoStatus{LastScan: c.scan, LivePR: c.pr}, Held: !c.gone}
		state, next := repoState(r, teamWording, !c.off, c.live)
		if state.Text != c.text || state.Class != c.class || next != c.next {
			t.Errorf("%+v: %q %q %q, want %q %q %q", c.scan, state.Text, state.Class, next, c.text, c.class, c.next)
		}
	}
	if state, next := repoState(teamRepo{Held: true}, teamWording, false, false); state.Text != "Not scanned yet" || next != "Waits until scanning is on" {
		t.Errorf("not scanned, scanning off: %q %q", state.Text, next)
	}
}

// Every outcome the runner writes has a label and a sentence of its own: a raw
// constant on the page would mean one was added without its wording.
func TestOutcomeLabels(t *testing.T) {
	for name, want := range map[string]cell{
		store.DayBudgetSpent:   {Text: "Budget spent"},
		store.DayRepoLimit:     {Text: "Repo limit"},
		store.DayCostLimit:     {Text: "Cost limit"},
		store.DayNothingToScan: {Text: "Nothing to scan"},
		store.DayFailed:        {Text: "Failed", Class: "bad"},
		store.DayModelFailed:   {Text: "Model failed", Class: "bad"},
		store.DayForgeFailed:   {Text: "Forge failed", Class: "bad"},
		store.DayInterrupted:   {Text: "Interrupted", Class: "warn"},
	} {
		got, why := outcome(store.DayStatus{Outcome: &name}, false)
		if got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
		if why == "" {
			t.Errorf("%s: no explanation", name)
		}
	}
}

// A run past the next day's start holds that day's run back until it ends; up
// to the start, and once it ended, the next run has its time.
func TestNextRunOfAnOverrun(t *testing.T) {
	beta, off := alpha(), alpha()
	beta.Slug, off.Slug, off.SecurityScan = "beta", "off", false
	d := deps(t, []*config.Team{alpha(), off}, nil)
	s := seeder{t: t, db: d.DB}
	s.day("alpha", "2026-12-13", t0.Add(-32*time.Hour), "", time.Time{})
	// Left open when it was switched off: nothing works on it.
	s.day("off", "2026-12-13", t0.Add(-32*time.Hour), "", time.Time{})
	start := time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)
	at := func(now time.Time) { d.Now = func() time.Time { return now } }
	const waits = `<span title="The run of Dec 14 waits until then">Next run <b>when `
	next := func(want string, paths ...string) {
		t.Helper()
		for _, path := range paths {
			body := page(t, d, path)
			wantAll(t, body, want)
			if n := strings.Count(body, "Next run"); n != 1 {
				t.Errorf("%s: %d next runs", path, n)
			}
		}
	}

	at(start.Add(-time.Minute))
	next("Next run <b>today, 02:00</b>", append(tabPaths, "/")...)
	for _, now := range []time.Time{start, t0} {
		at(now)
		next(waits+"this one ends</b></span>", tabPaths...)
		next(waits+"the run of alpha ends</b></span>", "/")
	}
	if strings.Contains(page(t, d, "/?team=off"), "Next run") {
		t.Error("a next run of a team switched off")
	}

	// Another team keeps the usual start, until it is late too.
	d.Teams = append(d.Teams, beta)
	next(waits+"the run of alpha ends, the other team&#39;s tomorrow, 02:00</b></span>", "/")
	next("Next run <b>tomorrow, 02:00</b>", "/?team=beta")
	s.day("beta", "2026-12-13", t0.Add(-32*time.Hour), "", time.Time{})
	next(waits+"one of the two runs going on ends</b></span>", "/")

	// The day's own run, going on.
	for _, team := range []string{"alpha", "beta"} {
		_, err := store.FinishDaysBefore(t.Context(), s.db, team, "2026-12-14", store.DayInterrupted, t0)
		s.must(err)
		s.day(team, "2026-12-14", t0, "", time.Time{})
	}
	next("Next run <b>tomorrow, 02:00</b>", append(tabPaths, "/")...)
}

// The newest open day of a team that scans is the run going on, past the next
// day's start too: the runner stops no run there. Closed by the runner, or left
// by a team switched off, it is interrupted.
func TestOpenDay(t *testing.T) {
	d, s := statsDeps(t)
	s.day("alpha", "2026-12-13", t0.Add(-32*time.Hour), "", time.Time{})
	s.running("alpha", "PAY", "web", "c", 40, 10, 0, t0.Add(-32*time.Hour), t0.Add(-31*time.Hour))
	const live, cut, reading = `>In progress<`, `<span class="pill warn">Interrupted</span><span class="ex">Cut off by a shutdown</span>`, "reading now"
	const today = `<td data-label="Today's run">`
	start := time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)
	for _, now := range []time.Time{start.Add(-time.Minute), start, start.Add(30 * time.Minute), t0} {
		d.Now = func() time.Time { return now }
		body := page(t, d, "/?team=alpha")
		wantAll(t, body, live, reading, "Being read now, stays on this commit")
		if strings.Contains(body, "Interrupted") || strings.Contains(body, "Continues with the next run") {
			t.Errorf("at %s the open day is shown as cut off", now)
		}
		wantAll(t, page(t, d, "/"), today+`<span class="pill run">In progress</span></td>`, `1 <span class="of">/ 3</span>`)
	}

	d.Teams[0].SecurityScan = false
	body := page(t, d, "/?team=alpha")
	wantAll(t, body, cut, "On hold while scanning is off", `<span class="pill off">Scanning off</span>`, "Scanning is off for this team")
	if strings.Contains(body, live) || strings.Contains(body, "Next run") {
		t.Error("a team switched off is shown as running, or with a next run")
	}
	wantAll(t, page(t, d, "/"), today+`<span class="na">None</span></td>`)

	// The next day's run closes it before it claims its own.
	d.Teams[0].SecurityScan = true
	_, err := store.FinishDaysBefore(t.Context(), s.db, "alpha", "2026-12-14", store.DayInterrupted, t0)
	s.must(err)
	body = page(t, d, "/?team=alpha")
	wantAll(t, body, `>Interrupted<`, "Continues with the next run")
	if strings.Contains(body, live) || strings.Contains(body, reading) {
		t.Error("a day the runner closed is shown as running")
	}
}
