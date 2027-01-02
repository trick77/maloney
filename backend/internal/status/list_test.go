package status

import (
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

const listCommit = "a1b2c3d4e5f60718"

// flaw writes a judged finding of alpha's PAY/api first seen at; its headline
// stands for its evidence hash, so no two are the same flaw.
func (s seeder) flaw(scanID int64, status, reason string, at time.Time, f store.Finding) int64 {
	s.t.Helper()
	f.ScanID, f.TeamSlug, f.Project, f.Repo, f.Day = scanID, "alpha", "PAY", "api", at.Format(time.DateOnly)
	f.Status, f.JudgeReason, f.EvidenceHashes, f.Fingerprint = status, &reason, []string{f.Headline}, "fp"
	if f.File == "" {
		f.File, f.Line, f.EndLine = "src/pay.go", 42, 42
	}
	if f.Category == "" {
		f.Category = "injection"
	}
	ids, err := store.InsertFindings(s.t.Context(), s.db, []store.Finding{f})
	s.must(err)
	s.stamp("findings", ids[0], at)
	return ids[0]
}

// inPR opens PAY/api's report PR 42 with the findings in it.
func (s seeder) inPR(at time.Time, ids ...int64) {
	s.t.Helper()
	pr, err := store.InsertPR(s.t.Context(), s.db, store.NewPR{TeamSlug: "alpha", Project: "PAY", Repo: "api", Branch: "b",
		CommitID: listCommit}, at)
	s.must(err)
	s.must(store.SetPROpened(s.t.Context(), s.db, pr, 42, at))
	for i, id := range ids {
		s.must(store.MarkReported(s.t.Context(), s.db, id, pr, int64(500+i), at))
	}
}

// listDeps is alpha with one finding per state, named after it.
func listDeps(t *testing.T) (Deps, seeder) {
	d, s := statsDeps(t)
	d.BrowseURL = func(tm *config.Team, project, repo, path, commit string, line int) string {
		return fmt.Sprintf("%s/projects/%s/repos/%s/browse/%s?at=%s#%d", tm.Forge.BaseURL, project, repo, path, commit, line)
	}
	day := 24 * time.Hour
	first := s.ended("alpha", "PAY", "api", listCommit, store.ScanCompleted, "", t0.Add(-9*day), t0.Add(-9*day))
	reported := s.flaw(first, store.FindingCritical, "critical", t0.Add(-9*day), store.Finding{Headline: "Reported flaw",
		Explanation: "Why it is one.", Attack: "How to use it.", Evidence: []string{"db.Query(q)"}, Proof: []string{"q := r.Form(x)"},
		File: "src/pay.go", Line: 42, EndLine: 44})
	s.flaw(first, store.FindingNotCritical, "limited_impact", t0.Add(-5*day), store.Finding{Headline: "Minor flaw"})
	muted := s.flaw(first, store.FindingCritical, "critical", t0.Add(-8*day), store.Finding{Headline: "Muted flaw"})
	fixed := s.flaw(first, store.FindingCritical, "critical", t0.Add(-7*day), store.Finding{Headline: "Fixed flaw"})
	s.inPR(t0.Add(-6*day), reported, muted, fixed)
	_, _, err := store.InsertMute(t.Context(), s.db, muted, 42, 7, "alice", store.MuteFalsePositive, "the proxy checks the role", t0.Add(-3*day))
	s.must(err)
	next := newScan("alpha", "PAY", "api", "ffff000011112222", 30)
	next.Fixed = []int64{fixed}
	id, err := store.InsertScan(t.Context(), s.db, next, t0.Add(-2*day))
	s.must(err)
	s.must(store.EndScan(t.Context(), s.db, id, store.ScanCompleted, "", t0.Add(-2*day)))
	return d, s
}

// cutAt splits a findings tab into its figures and its list.
func cutAt(t *testing.T, body string) (figures, list string) {
	t.Helper()
	figures, list, ok := strings.Cut(body, `id="judged"`)
	if !ok {
		t.Fatalf("no findings list: %s", body)
	}
	return figures, list
}

func TestFindingsList(t *testing.T) {
	d, _ := listDeps(t)
	const reported, minor, muted, fixed = "Reported flaw", "Minor flaw", "Muted flaw", "Fixed flaw"
	for query, want := range map[string][]string{
		"":                                     {minor, reported},
		"&state=open&verdict=critical":         {reported},
		"&verdict=not_critical":                {minor},
		"&state=muted":                         {muted},
		"&state=resolved":                      {fixed},
		"&state=all":                           {fixed, muted, minor, reported},
		"&state=all&verdict=critical":          {fixed, muted, reported},
		"&state=resolved&verdict=not_critical": nil,
		// None of the choices: the default.
		"&state=LEAK%22%3E%3Cb%3E&verdict=LEAK": {minor, reported},
	} {
		t.Run(query, func(t *testing.T) {
			body := page(t, d, "/findings?team=alpha"+query)
			_, list := cutAt(t, body)
			var got []string
			for _, m := range regexp.MustCompile(`<summary>([^<]*)</summary>`).FindAllStringSubmatch(list, -1) {
				got = append(got, m[1])
			}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("listed %q, want %q", got, want)
			}
			if strings.Contains(list, "No finding matches these filters.") != (want == nil) {
				t.Error("the empty state and the rows disagree")
			}
			if strings.Contains(body, "LEAK") {
				t.Error("the query is echoed")
			}
			if n := strings.Count(list, `aria-current="true"`); n != 2 {
				t.Errorf("%d current choices, want one per filter", n)
			}
		})
	}

	_, list := cutAt(t, page(t, d, "/findings?team=alpha&state=all"))
	wantAll(t, list,
		`<span class="pill bad">Critical</span><span class="l2 code">injection</span>`,
		`<span class="pill ">Not critical</span><span class="l2">Limited impact</span>`,
		`<a href="https://bitbucket.example.com/bb/projects/PAY/repos/api/browse/src/pay.go?at=`+listCommit+
			`#42" class="code" rel="noopener noreferrer" title="At commit a1b2c3d4e5">src/pay.go:42-44</a>`,
		`<span title="First found 2026-12-05 10:00 UTC">9d</span>`,
		"<p>Why it is one.</p>", "<p>How to use it.</p>", "<pre>db.Query(q)</pre>", "<pre>q := r.Form(x)</pre>",
		`<span class="pill run">Reported</span><span class="l2" title="Reported 2026-12-08 10:00 UTC, pull request open">In `+
			`<a href="https://bitbucket.example.com/bb/projects/PAY/repos/api/pull-requests/42/overview" rel="noopener noreferrer">PR #42</a></span>`,
		`<span class="pill off" title="Only critical findings are reported">Not reported</span>`,
		// A reviewer's own words stay as written.
		`Muted</span><span class="l2">By alice, 3d ago</span><span class="l2">the proxy checks the role</span>`,
		`<span class="pill on" title="A later scan found its file or its lines gone, 2026-12-12 10:00 UTC">Resolved</span>`+
			`<span class="l2">Lines gone, 2d ago</span>`,
		// The filters keep the team and each other's value, and lead back to the list.
		`<a href="findings?team=alpha#judged">Open</a>`, `<a href="findings?state=all&amp;team=alpha#judged" aria-current="true">All</a>`,
		`<a href="findings?state=all&amp;team=alpha&amp;verdict=critical#judged">Critical</a>`)
	if strings.Contains(list, "masked") {
		t.Error("masking said without a secret")
	}
}

// An accepted risk says so instead of "Muted", and the muted filter lists it.
func TestFindingsListAcceptedRisk(t *testing.T) {
	d, s := statsDeps(t)
	scan := s.ended("alpha", "PAY", "api", listCommit, store.ScanCompleted, "", t0, t0)
	id := s.flaw(scan, store.FindingCritical, "critical", t0, store.Finding{Headline: "Weak cipher"})
	_, _, err := store.InsertMute(t.Context(), s.db, id, 42, 7, "alice", store.MuteAcceptedRisk, "the URL must stay short", t0.Add(-3*24*time.Hour))
	s.must(err)
	_, list := cutAt(t, page(t, d, "/findings?team=alpha&state=muted"))
	wantAll(t, list, `<span class="pill off" title="Accepted as a risk in a report PR, not reported again">Risk accepted</span>`+
		`<span class="l2">By alice, 3d ago</span><span class="l2">the URL must stay short</span>`)
}

// A finding resolved as not found again, as releases before the recheck did,
// still says so.
func TestFindingsListNotFoundAgain(t *testing.T) {
	d, s := statsDeps(t)
	id := s.flaw(1, store.FindingCritical, "critical", t0.Add(-48*time.Hour), store.Finding{Headline: "Checked now"})
	scan, err := store.InsertScan(t.Context(), s.db, newScan("alpha", "PAY", "api", listCommit, 30), t0.Add(-time.Hour))
	s.must(err)
	s.must(store.CompleteScan(t.Context(), s.db, scan, "", t0.Add(-time.Hour)))
	_, err = s.db.ExecContext(t.Context(), `UPDATE findings SET resolved_at = ?, resolved_scan_id = ?, resolved_reason = ?
		WHERE id = ?`, t0.Add(-time.Hour).UTC().Format(time.RFC3339), scan, store.ResolvedNotFoundAgain, id)
	s.must(err)
	_, list := cutAt(t, page(t, d, "/findings?team=alpha&state=resolved"))
	wantAll(t, list, `<span class="pill on" title="Its file changed, and the scan that read it did not find it again, 2026-12-14 09:00 UTC">`+
		`Resolved</span><span class="l2">Not found again, 1h ago</span>`)
}

// A missed finding the judge no longer holds says so.
func TestFindingsListJudgeCleared(t *testing.T) {
	d, s := statsDeps(t)
	id := s.flaw(1, store.FindingCritical, "critical", t0.Add(-48*time.Hour), store.Finding{Headline: "Checked now"})
	at := t0.Add(-time.Hour)
	scanID := s.ended("alpha", "PAY", "api", listCommit, store.ScanCompleted, "", at, at)
	site := store.FindingSite{ScanID: scanID, TeamSlug: "alpha", Project: "PAY", Repo: "api", Day: at.Format(time.DateOnly)}
	s.must(store.CommitRecheck(t.Context(), s.db, site, scan.JudgeRun{}, []store.Recheck{{FindingID: id}}, at))
	_, list := cutAt(t, page(t, d, "/findings?team=alpha&state=resolved"))
	wantAll(t, list, `<span class="pill on" title="Its file changed, the scan did not find it again, and the judge, `+
		`shown the code as it is now, no longer holds it, 2026-12-14 09:00 UTC">`+
		`Resolved</span><span class="l2">Cleared by the judge, 1h ago</span>`)
}

// The lifecycle figures: what is open by age, whenever it was found, and what
// was fixed in the period, per verdict. A muted finding is in neither.
func TestLifecycleFigures(t *testing.T) {
	d, s := listDeps(t)
	s.flaw(1, store.FindingNotCritical, "limited_impact", t0.AddDate(0, 0, -100), store.Finding{Headline: "Old flaw"})
	figures, _ := cutAt(t, page(t, d, "/findings?team=alpha"))
	bar := func(label, width, value string) string {
		return `<span class="l">` + label + `</span>` + meterOf(width) + `<b>` + value + `</b>`
	}
	wantAll(t, figures,
		tileOf("Critical", "1"), tileOf("Not critical", "2"),
		bar("Under 7 days", "100.00%", `1<span class="of">0 critical</span>`), bar("7 to 30 days", "100.00%", `1<span class="of">1 critical</span>`),
		bar("30 to 90 days", "", `0<span class="of">0 critical</span>`),
		bar("90 days and more", "100.00%", `1<span class="of">0 critical</span>`),
		// Found seven days ago, fixed two days ago.
		tileOf("Fixed, critical", "1"), tileOf("Median time to fix, critical", "5d"),
		tileOf("Fixed, not critical", "0"), naTile("Median time to fix, not critical", "None fixed"))

	// Fixed before the period: no figure.
	d.Now = func() time.Time { return t0.AddDate(0, 0, 60) }
	figures, _ = cutAt(t, page(t, d, "/findings?team=alpha"))
	wantAll(t, figures, tileOf("Fixed, critical", "0"), naTile("Median time to fix, critical", "None fixed"))
}

// Without a link's parts the place stands as text.
func TestFindingsListWithoutLink(t *testing.T) {
	d, _ := listDeps(t)
	for name, browse := range map[string]func(*config.Team, string, string, string, string, int) string{
		"no func": nil,
		"no page": func(*config.Team, string, string, string, string, int) string { return "" },
	} {
		d.BrowseURL = browse
		if _, list := cutAt(t, page(t, d, "/findings?team=alpha")); !strings.Contains(list, `<span class="code">src/pay.go:42-44</span>`) {
			t.Errorf("%s: the place is missing or linked", name)
		}
	}
}

func TestFindingsListIsCut(t *testing.T) {
	d, s := statsDeps(t)
	add := func(n int) {
		for i := range n {
			s.flaw(1, store.FindingCritical, "critical", t0, store.Finding{Headline: fmt.Sprintf("flaw %d of %d", i, n)})
		}
	}
	const cut = "Only the newest 200 are shown."
	add(ListLimit)
	if body := page(t, d, "/findings?team=alpha"); strings.Count(body, "<summary>") != ListLimit || strings.Contains(body, cut) {
		t.Errorf("%d findings at the limit, cut said = %v", strings.Count(body, "<summary>"), strings.Contains(body, cut))
	}
	add(1)
	body := page(t, d, "/findings?team=alpha")
	if n := strings.Count(body, "<summary>"); n != ListLimit || !strings.Contains(body, cut) || !strings.Contains(body, "flaw 0 of 1<") {
		t.Errorf("%d findings over the limit, want the newest %d and a line saying so", n, ListLimit)
	}
}

// What a finding's entry says about its patch proposal, after the proof.
func TestFindingsListFix(t *testing.T) {
	const caption, thin, modelNote = `<p class="cap">`, `<p class="thin">`, `<p class="thin">Proposed by a model, not tested.</p>`
	proposed := store.FindingFix{Status: store.FixProposed, Line: 42, EndLine: 44, Replacement: "a := `<b>`\n\n\tb()", Hint: "Bind <i>it</i>."}
	oneLine := proposed
	oneLine.EndLine, oneLine.Hint = 42, ""
	hint := store.FindingFix{Status: store.FixHintOnly, Reason: "no_replacement", Hint: "Check the role."}
	tooLong := hint
	tooLong.Reason = "too_long"
	const code = "<pre>a := `&lt;b&gt;`\n\n\tb()</pre>"
	const rejected = thin + `Not in the PR comment: the forge refused the comment that carried it.</p>`
	for name, tc := range map[string]struct {
		fix      *store.FindingFix
		category string
		verdict  string
		rejected bool
		want     []string
	}{
		"never asked": {},
		"proposed": {fix: &proposed, want: []string{caption + "Suggested change, replaces lines 42–44</p>", code,
			"<p>Bind &lt;i&gt;it&lt;/i&gt;.</p>", modelNote}},
		"one line, no hint": {fix: &oneLine, want: []string{caption + "Suggested change, replaces line 42</p>", code, modelNote}},
		"proposed, refused": {fix: &proposed, rejected: true, want: []string{caption + "Suggested change, replaces lines 42–44</p>", code,
			"<p>Bind &lt;i&gt;it&lt;/i&gt;.</p>", modelNote, rejected}},
		"hint only": {fix: &hint, want: []string{caption + "How to fix</p>", "<p>Check the role.</p>",
			thin + "The fix needs more than one place.</p>"}},
		"hint only, too long": {fix: &tooLong, want: []string{caption + "How to fix</p>", "<p>Check the role.</p>", thin + "Too long.</p>"}},
		"hint only, refused":  {fix: &hint, rejected: true, want: []string{caption + "How to fix</p>", "<p>Check the role.</p>", rejected}},
		"none":                {fix: &store.FindingFix{Status: store.FixNone}, want: []string{thin + "No suggested change</p>"}},
		"none, why":           {fix: &store.FindingFix{Status: store.FixNone, Reason: "empty"}, want: []string{thin + "No suggested change: Empty</p>"}},
		"failed":              {fix: &store.FindingFix{Status: store.FixFailed, Reason: "timed_out"}, want: []string{thin + "No suggested change: Timed out</p>"}},
		"skipped":             {fix: &store.FindingFix{Status: store.FixSkipped, Reason: store.FixReasonDayCost}, want: []string{thin + "No suggested change: Day cost limit</p>"}},
		"hardcoded secret": {category: "hardcoded_secret", want: []string{caption + "How to fix</p>",
			"<p>Treat this credential as compromised: rotate it, then remove it from the code and the git history.</p>"}},
		// Judged harmless, a test credential say: nothing to rotate.
		"secret, not critical": {category: "hardcoded_secret", verdict: store.FindingNotCritical},
	} {
		t.Run(name, func(t *testing.T) {
			d, s := statsDeps(t)
			verdict := store.FindingCritical
			if tc.verdict != "" {
				verdict = tc.verdict
			}
			id := s.flaw(1, verdict, "critical", t0, store.Finding{Headline: "Flaw", Category: tc.category, Proof: []string{"proof()"}})
			if tc.fix != nil {
				s.fixed(id, "alpha", "PAY", "api", t0, *tc.fix)
			}
			if tc.rejected {
				s.must(store.MarkFixRejected(t.Context(), s.db, id))
			}
			_, list := cutAt(t, page(t, d, "/findings?team=alpha"))
			_, rest, ok := strings.Cut(list, "<pre>proof()</pre>\n")
			rest, _, closed := strings.Cut(rest, "</div>")
			if !ok || !closed {
				t.Fatalf("no proof in %s", list)
			}
			var want string
			for _, w := range tc.want {
				want += "          " + w + "\n"
			}
			if got := strings.TrimSuffix(rest, "        "); got != want {
				t.Errorf("after the proof:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// Beside a place at a later commit the proposal's line numbers stand only when
// the file is the same there.
func TestFindingsListFixSeenLater(t *testing.T) {
	const numbered, earlier = "Suggested change, replaces lines 42–44</p>", "Suggested change, written for an earlier version of this file"
	o1, o2 := "o1", "o2"
	for name, tc := range map[string]struct {
		judged, seen *string
		scanGone     bool
		want         string
	}{
		"same blob":               {&o1, &o1, false, numbered},
		"another blob":            {&o1, &o2, false, earlier + " (commit a1b2c3d4e5)</p>"},
		"unknown":                 {nil, nil, false, earlier + " (commit a1b2c3d4e5)</p>"},
		"another blob, scan gone": {&o1, &o2, true, earlier + "</p>"},
	} {
		t.Run(name, func(t *testing.T) {
			d, s := statsDeps(t)
			first := s.ended("alpha", "PAY", "api", listCommit, store.ScanCompleted, "", t0, t0)
			id := s.flaw(first, store.FindingCritical, "critical", t0, store.Finding{Headline: "Flaw", FileOID: tc.judged})
			s.fixed(id, "alpha", "PAY", "api", t0, store.FindingFix{Status: store.FixProposed, Line: 42, EndLine: 44, Replacement: "fixedCode()"})
			later := s.ended("alpha", "PAY", "api", "ffff000011112222", store.ScanCompleted, "", t0, t0)
			s.flaw(later, store.FindingRepeat, "", t0, store.Finding{Headline: "Flaw", FileOID: tc.seen, RepeatOf: &id,
				File: "src/pay.go", Line: 90, EndLine: 90})
			if tc.scanGone {
				_, err := s.db.ExecContext(t.Context(), `DELETE FROM scans WHERE id = ?`, first)
				s.must(err)
			}
			_, list := cutAt(t, page(t, d, "/findings?team=alpha"))
			wantAll(t, list, "src/pay.go:90", "<pre>fixedCode()</pre>", `<p class="cap">`+tc.want)
			if tc.want != numbered && strings.Contains(list, "42") {
				t.Errorf("names a line of the earlier version: %s", list)
			}
		})
	}
}

// Every text a model or a reviewer wrote is shown as text: no element, no
// link, no reordering character of theirs reaches the page.
func TestFindingsListIsInert(t *testing.T) {
	d, s := listDeps(t)
	const bidi = "\u202e\u2066\u200f\x07"
	evil := func(where string) string {
		return bidi + `"'><script>x</script><img src=x onerror=x> javascript:alert(1) https://evil.test/ ` + where
	}
	id := s.flaw(1, store.FindingNotCritical, evil("REASON"), t0, store.Finding{Headline: evil("HEADLINE"), Category: evil("CATEGORY"),
		Explanation: evil("EXPLANATION"), Attack: "javascript:alert(1)\n</p></details>" + evil("ATTACK"),
		File: "javascript:alert(1)//" + evil("FILE"), Line: 1, EndLine: 1,
		Evidence: []string{"</pre>" + evil("EVIDENCE")}, Proof: []string{"</pre>" + evil("PROOF")}})
	_, _, err := store.InsertMute(t.Context(), s.db, id, 42, 9, evil("MUTER"), store.MuteFalsePositive, evil("WHY"), t0)
	s.must(err)

	res, body := get(t, Routes(d), "/findings?team=alpha&state=muted")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	checkHeaders(t, res, prLinkRE.ReplaceAllString(body, "<a"), CSPForm, "'self'")
	_, list := cutAt(t, body)
	for _, where := range []string{"REASON", "HEADLINE", "CATEGORY", "EXPLANATION", "ATTACK", "FILE", "EVIDENCE", "PROOF", "MUTER", "WHY"} {
		if want := html.EscapeString(strings.TrimPrefix(evil(where), bidi)); !strings.Contains(list, want) {
			t.Errorf("%s is not on the page as text", where)
		}
	}
	for _, tag := range []string{"<script", "<img", "<a href=\"javascript", "\u202e", "\u2066", "\u200f", "\x07"} {
		if strings.Contains(list, tag) {
			t.Errorf("the list carries %q", tag)
		}
	}
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(list, -1) {
		if !strings.HasPrefix(m[1], "https://bitbucket.example.com/bb/projects/PAY/repos/api/") && !strings.HasPrefix(m[1], "findings") {
			t.Errorf("a link to %q", m[1])
		}
	}
	if o, c := strings.Count(list, "<details"), strings.Count(list, "</details>"); o != 2 || c != 2 {
		t.Errorf("%d details opened, %d closed, want 2 each", o, c)
	}
}

// Evidence and proof lines are masked as in the PR comment: by their own
// look, by the finding's flag, and by a key and its literal on two lines.
func TestFindingsListMasksSecrets(t *testing.T) {
	d, s := statsDeps(t)
	s.flaw(1, store.FindingCritical, "critical", t0, store.Finding{Headline: "shape",
		Evidence: []string{`apiKey := "hunter2pass"`}, Proof: []string{"plain proof line"}})
	s.flaw(1, store.FindingCritical, "critical", t0, store.Finding{Headline: "flag", HasSecret: true,
		Evidence: []string{"flagged evidence line"}, Proof: []string{"flagged proof line"}})
	s.flaw(1, store.FindingCritical, "critical", t0, store.Finding{Headline: "two lines",
		Evidence: []string{"call()"}, Proof: []string{"static final String DB_PASSWORD =", `    "correcthorse";`}})
	_, list := cutAt(t, page(t, d, "/findings?team=alpha"))
	for _, secret := range []string{"hunter2pass", "flagged", "correcthorse"} {
		if strings.Contains(list, secret) {
			t.Errorf("the page shows %q", secret)
		}
	}
	wantAll(t, list, "<pre>apiKey := ****</pre>", "<pre>plain proof line</pre>", "<pre>call()</pre>")
	if n := strings.Count(list, "Lines that may hold a secret are masked."); n != 3 {
		t.Errorf("masking said %d times, want for each finding", n)
	}
}
