package status

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// t0 is the fixed clock: 10:00 UTC on a Monday.
var t0 = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func alpha() *config.Team {
	return &config.Team{Slug: "alpha", Model: "gpt-5.5", Language: config.EN, SecurityScan: true,
		Forge:         config.Forge{Kind: config.KindBitbucket, BaseURL: "https://bitbucket.example.com/bb", Token: markToken, Username: "bot"},
		WebhookSecret: markWebhook, APIKey: markAPIKey}
}

// deps is the page behind a login, its user without a name.
func deps(t *testing.T, teams []*config.Team, disabled map[string]string) Deps {
	return Deps{DB: openDB(t), Teams: teams, Disabled: disabled, Version: "1.2.3",
		User: func(*http.Request) string { return "" }, LogoutPath: "/logout",
		Scan: config.Scan{DayStartHour: 2, DayStartMinute: 0, MaxCallsPerDay: 3, MaxReposPerDay: 1,
			MaxNanoUSDPerDay: 2_500_000_000},
		Now: func() time.Time { return t0 }}
}

func get(t *testing.T, h http.Handler, path string) (*http.Response, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	res := rec.Result()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}

// seedAlpha gives alpha one repo in every scan state, findings in every
// status, two scan days and a live report PR.
func seedAlpha(t *testing.T, db *Deps) {
	s := seeder{t: t, db: db.DB}
	s.day("alpha", "2026-12-13", t0.Add(-32*time.Hour), store.DayBudgetSpent, t0.Add(-30*time.Hour))
	s.call("alpha", "2026-12-13", store.CallProfile, nano(0.25))
	s.call("alpha", "2026-12-13", store.CallScan, nano(1.5))
	s.call("alpha", "2026-12-13", store.CallJudge, nil)
	s.day("alpha", "2026-12-14", t0.Add(-8*time.Hour), "", time.Time{})
	s.day("alpha", "2026-12-12", t0.Add(-56*time.Hour), store.DayFailed, t0.Add(-55*time.Hour))
	s.day("alpha", "2026-12-11", t0.Add(-80*time.Hour), store.DayRepoLimit, t0.Add(-79*time.Hour))

	api := s.ended("alpha", "PAY", "api", "a1b2c3d4e5f60718", store.ScanCompleted, "", t0.Add(-31*time.Hour), t0.Add(-3*time.Hour))
	s.findings(api, "alpha", "PAY", "api", store.FindingCritical, 2)
	s.findings(api, "alpha", "PAY", "api", store.FindingMuted, 1)
	s.findings(api, "alpha", "PAY", "api", store.FindingNotCritical, 4)
	s.findings(api, "alpha", "PAY", "api", store.FindingDroppedValidation, 3)
	s.pr("alpha", "PAY", "api", 42, t0.Add(-3*time.Hour))
	s.ended("alpha", "PAY", "legacy", "ffff0000", store.ScanAbandoned, store.EndHeadMoved, t0.Add(-50*time.Hour), t0.Add(-49*time.Hour))
	s.pr("alpha", "PAY", "legacy", 0, t0.Add(-49*time.Hour))
	s.tooLarge("alpha", "OPS", "monorepo", t0.Add(-5*time.Hour))
	s.running("alpha", "PAY", "web", "deadbeefcafe1234", 40, 10, 2, t0.Add(-2*time.Hour), t0.Add(-25*time.Minute))
}

func TestPage(t *testing.T) {
	beta := &config.Team{Slug: "beta", Model: "claude-x", Language: config.DE, Forge: config.Forge{BaseURL: "https://b.example"}}
	d := deps(t, []*config.Team{alpha(), beta}, map[string]string{
		"zeta":  "bitbucket.token_env: environment variable ZETA_TOKEN is not set",
		"gamma": "model: <script>alert(1)</script>",
	})
	seedAlpha(t, &d)
	res, body := get(t, Routes(d), "/")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	for _, want := range []string{
		// header
		"version <b>1.2.3</b>", "Tue 2026-12-15 02:00, in 16h", "3 budget calls, 1 repository and $2.50 per team and day",
		// team facts, the middot spaced
		`<h2>alpha</h2>`, `<span class="code">gpt-5.5</span>&ensp;·&ensp;English`, `<span class="pill on">scanning on</span>`,
		`<h2>beta</h2>`, `German`, `<span class="pill off">scanning off</span>`,
		// days
		`<td title="started 2026-12-13 02:00 UTC, finished 2026-12-13 04:00 UTC"><span class="yr">2026-</span>12-13</td>`,
		`<span class="pill on" title="the day&#39;s calls are used up">budget spent</span>`,
		`<span class="pill on" title="the day&#39;s repositories were scanned or got a report pull request, calls left over">repo limit</span>`,
		`<td class="num">2<span class="of"> / 3</span></td><td class="num">3</td><td class="num">$1.75<div class="sub">&#43; 1 unpriced</div></td>`,
		// today: the running scan's one unpriced call, no cost to show
		`<span class="pill run">in progress</span></td><td class="num">1<span class="of"> / 3</span></td><td class="num">1</td><td class="num">–<div class="sub">&#43; 1 unpriced</div></td>`,
		`<span class="pill bad" title="the day ended on an error; the log says which">failed</span></td><td class="num">0<span class="of"> / 3</span></td><td class="num">0</td><td class="num">–</td>`,
		`<span class="pill bad" title="the day ended on an error; the log says which">failed</span>`,
		// repos: every state
		`<span class="pill on">completed</span>`,
		`<span class="pill bad">abandoned</span>`, `<span class="why">the clone lost the scanned commit and the branch had moved on</span>`,
		`<span class="pill warn">too large</span>`,
		`<span class="pill run">running</span><progress value="12" max="40" aria-label="files done">12 of 40</progress><span class="why">12 of 40 files</span>`,
		`<span class="code" title="main">deadbeefca</span>`, `<span title="2026-12-14 09:35 UTC">25m ago</span>`,
		`<span title="2026-12-14 07:00 UTC">3h ago</span>`,
		// counters, muted included, zeros left out
		`<span class="c crit" title="judged critical"><b>2</b>critical</span>`,
		`<b>4</b>not critical`, `<b>3</b>invalid`, `<span class="c muted" title="marked a false positive in a report PR"><b>1</b>muted</span>`,
		// report PR: the link, and an opening one without
		`<a href="https://bitbucket.example.com/bb/projects/PAY/repos/api/pull-requests/42/overview" rel="noopener noreferrer">PR #42</a>`,
		`<span class="sub">opening</span>`,
		// empty states of a team with no scan yet
		"No scan day yet.", "No repository scanned yet.",
		// disabled teams, sorted, reasons escaped
		`<h2>gamma</h2><span class="pill bad">disabled</span>`, `model: &lt;script&gt;alert(1)&lt;/script&gt;`,
		"ZETA_TOKEN is not set",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if strings.Contains(body, "<script") {
		t.Error("page carries a script element")
	}
	if strings.Index(body, "<h2>gamma</h2>") > strings.Index(body, "<h2>zeta</h2>") ||
		strings.Index(body, "<h2>beta</h2>") > strings.Index(body, "<h2>gamma</h2>") {
		t.Error("teams out of order: enabled in config order, then disabled by slug")
	}
	// The repo rows of alpha: by project, then slug.
	order := []string{">monorepo<", ">api<", ">legacy<", ">web<"}
	for i := 1; i < len(order); i++ {
		if strings.Index(body, order[i-1]) > strings.Index(body, order[i]) {
			t.Errorf("%s after %s", order[i-1], order[i])
		}
	}
	if n := strings.Count(body, "<a ") - len(tabs); n != 1 {
		t.Errorf("%d links beside the tabs, want the one report PR", n)
	}
}

func TestPRLinkOnGitHub(t *testing.T) {
	tm := alpha()
	tm.Forge = config.Forge{Kind: config.KindGitHub, BaseURL: "https://github.com", Username: "bot"}
	d := deps(t, []*config.Team{tm}, nil)
	seedAlpha(t, &d)
	_, body := get(t, Routes(d), "/")
	if want := `<a href="https://github.com/PAY/api/pull/42" rel="noopener noreferrer">PR #42</a>`; !strings.Contains(body, want) {
		t.Errorf("page lacks %s", want)
	}
}

// Nothing of a finding's text, its file, the repo profile or a team's
// secrets reaches the page, but for the Findings tab's list: it shows the
// texts and files, and still no profile, related name or secret.
func TestPageLeaksNothing(t *testing.T) {
	d := deps(t, []*config.Team{alpha()}, map[string]string{"off": "webhook_secret_env: environment variable X is empty"})
	seedAlpha(t, &d)
	// Enough reported ones for the categories to show, none a known id.
	seeder{t: t, db: d.DB}.reported("alpha", "PAY", "legacy", markCategory, store.FindingCritical, minReported, t0, t0)
	for _, tab := range []struct{ path, data string }{
		{"/", "<b>2</b>critical"},
		{"/findings", `<span class="l">unknown</span>`},
		{"/cost", tileOf("Total", "$1.75")},
		{"/operations", tileOf("Repositories scanned", `1<span class="of"> of 4</span>`)},
	} {
		_, body := get(t, Routes(d), tab.path)
		if tab.path == "/findings" {
			figures, list := cutAt(t, body)
			for _, m := range []string{markRelated, markProfile, markToken, markWebhook, markAPIKey} {
				if strings.Contains(list, m) {
					t.Errorf("the findings list carries %s", m)
				}
			}
			body = figures
		}
		for _, m := range []string{markHeadline, markExplain, markAttack, markEvidence, markFile, markCategory, markJudge,
			markProof, markRelated, markProfile, markToken, markWebhook, markAPIKey, "LEAK"} {
			if strings.Contains(body, m) {
				t.Errorf("%s carries %s", tab.path, m)
			}
		}
		if !strings.Contains(body, tab.data) {
			t.Errorf("%s lacks %s: the leak check saw no data", tab.path, tab.data)
		}
	}
}

// A token pasted into teams.yaml in place of a variable name does not reach
// the page through the disabled team's reason, as config builds it.
func TestPageLeaksNoPastedSecret(t *testing.T) {
	const pasted = "BBDC-NzQ2MjLEAKCHECK/x+y=="
	path := filepath.Join(t.TempDir(), "teams.yaml")
	if err := os.WriteFile(path, []byte("teams:\n"+
		"  - slug: pasted\n    projects: [{key: PAY}]\n    model: mimo-v2.6-pro\n"+
		"    bitbucket: {url: https://b.example.com, token_env: '"+pasted+"', username: bot}\n"+
		"    webhook_secret_env: HOOK\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, disabled, err := config.LoadTeams(path, func(string) (string, bool) { return "x", true })
	if err != nil {
		t.Fatal(err)
	}
	h := Routes(deps(t, []*config.Team{alpha()}, disabled))
	_, body := get(t, h, "/")
	if !strings.Contains(body, "<h2>pasted</h2>") || !strings.Contains(body, "is not a variable name") {
		t.Fatalf("page lacks the disabled team and its reason: %s", body)
	}
	for _, path := range tabPaths {
		if _, body := get(t, h, path); strings.Contains(body, "LEAKCHECK") {
			t.Errorf("%s carries the pasted token", path)
		}
	}
}

// A repo the team holds but never scanned shows as such, once; a scanned
// one keeps its scan row whatever the spelling Repos gives.
func TestNotScannedYet(t *testing.T) {
	d := deps(t, []*config.Team{alpha()}, nil)
	s := seeder{t: t, db: d.DB}
	s.day("alpha", "2026-12-11", t0.Add(-80*time.Hour), store.DayInterrupted, t0.Add(-56*time.Hour))
	s.ended("alpha", "PAY", "api", "a1b2c3d4e5f60718", store.ScanCompleted, "", t0.Add(-31*time.Hour), t0.Add(-3*time.Hour))
	s.ended("alpha", "OPS", "gone", "0123456789", store.ScanAbandoned, store.EndBranchGone, t0.Add(-4*time.Hour), t0.Add(-4*time.Hour))
	d.Repos = func(team string) []store.RepoRef {
		if team != "alpha" {
			return nil
		}
		return []store.RepoRef{{Project: "pay", Repo: "API"}, {Project: "PAY", Repo: "fresh"}, {Project: "PAY", Repo: "fresh"}}
	}
	_, body := get(t, Routes(d), "/")
	if n := strings.Count(body, "not scanned yet"); n != 1 {
		t.Errorf("not scanned yet shown %d times, want once (PAY/fresh)", n)
	}
	if !strings.Contains(body, `<span class="name">fresh</span>`) {
		t.Error("PAY/fresh missing")
	}
	if strings.Count(body, `<span class="name">api</span>`) != 1 || strings.Contains(body, `<span class="name">API</span>`) {
		t.Error("PAY/api listed again under Repos' spelling")
	}
	for _, want := range []string{">interrupted<", "the branch is gone"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestNoTeams(t *testing.T) {
	_, body := get(t, Routes(deps(t, nil, nil)), "/")
	if !strings.Contains(body, "No teams are configured.") {
		t.Errorf("no empty state: %s", body)
	}
}

var styleRE = regexp.MustCompile(`(?s)<style>(.*?)</style>`)

var prLinkRE = regexp.MustCompile(`<a href="https://bitbucket\.example\.com/[^"]*"`)

// tabPaths are the four views.
var tabPaths = []string{"/", "/findings", "/cost", "/operations"}

func TestHeaders(t *testing.T) {
	d := deps(t, []*config.Team{alpha(), {Slug: "beta", Language: config.DE}}, nil)
	seedAlpha(t, &d)
	seedCosts(seeder{t: t, db: d.DB}, "beta")
	for _, path := range tabPaths {
		t.Run(path, func(t *testing.T) {
			res, body := get(t, Routes(d), path)
			checkHeaders(t, res, prLinkRE.ReplaceAllString(body, "<a"), CSPForm, "'self'")
		})
	}
}

// Mounted without a login a tab says so and nothing else: no team, enabled
// or disabled, no figure, no setting.
func TestNoLoginShowsNothing(t *testing.T) {
	d := deps(t, []*config.Team{alpha()}, map[string]string{"gamma": "model: unknown"})
	seedAlpha(t, &d)
	for _, path := range tabPaths {
		if _, body := get(t, Routes(d), path); !strings.Contains(body, "alpha") {
			t.Fatalf("%s behind the login lacks the team: nothing to hide", path)
		}
	}
	d.User = nil
	h := Routes(d)
	for _, path := range tabPaths {
		t.Run(path, func(t *testing.T) {
			res, body := get(t, h, path)
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("status %d, want 403", res.StatusCode)
			}
			checkHeaders(t, res, body, CSP, "'none'")
			wantAll(t, body, "<h1>Login required</h1>", `href="icon.svg?v=`+iconVersion,
				`src="icon.svg?v=`+iconVersion, `url("fonts/`)
			_, main, _ := strings.Cut(body, "</style>")
			if regexp.MustCompile(`>[^<]*\d[^<]*<`).MatchString(main) {
				t.Errorf("a figure: %s", main)
			}
			for _, not := range []string{"alpha", "gamma", "gpt-5.5", "1.2.3", "PAY", "BACKEND_", "<nav", "<form", "<section", "<table", "<a "} {
				if strings.Contains(main, not) {
					t.Errorf("the notice carries %q", not)
				}
			}
		})
	}
	if res, _ := get(t, h, "/icon.svg"); res.StatusCode != http.StatusOK {
		t.Errorf("icon = %d, want 200", res.StatusCode)
	}
}

func TestLoggedIn(t *testing.T) {
	const form = `<form class="logout" method="post" action="/logout"><button>Logout</button></form>`
	d := deps(t, []*config.Team{alpha()}, nil)
	seedAlpha(t, &d)
	d.User = func(r *http.Request) string { return r.Header.Get("X-Test-User") }
	h := Routes(d)
	for _, path := range tabPaths {
		for _, c := range []struct{ user, want string }{
			{"jane@example.com", "<span><b>jane@example.com</b></span>"},
			{"<script>x</script>", "<span><b>&lt;script&gt;x&lt;/script&gt;</b></span>"},
			{"", ""},
		} {
			t.Run(path+" "+c.user, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Header.Set("X-Test-User", c.user)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				body := rec.Body.String()
				checkHeaders(t, rec.Result(), prLinkRE.ReplaceAllString(body, "<a"), CSPForm, "'self'")
				if strings.Count(body, form) != 1 {
					t.Error("want one logout form")
				}
				if !strings.Contains(body, c.want) {
					t.Errorf("page lacks %s", c.want)
				}
				if strings.Contains(body, "<b></b>") {
					t.Error("an empty name element")
				}
			})
		}
	}
}

// The login page holds the token form always, the provider's button beside
// it when there is one, and nothing of the tabs.
func TestLogin(t *testing.T) {
	const (
		form   = `<form class="token" method="post" action="/login">`
		button = `<a class="btn primary" href="/auth/login">Log in</a>`
		folded = "<details>"
		open   = "<details open>"
	)
	for name, c := range map[string]struct {
		page      LoginPage
		want, not []string
	}{
		"token only": {LoginPage{Status: http.StatusOK},
			[]string{form, " autofocus>"}, []string{button, "<details", `role="alert"`}},
		"with a provider": {LoginPage{Status: http.StatusOK, OIDCPath: "/auth/login"},
			[]string{form, button, folded}, []string{"autofocus", `role="alert"`}},
		"wrong token": {LoginPage{Status: http.StatusUnauthorized, Error: "No <b>entry</b>.", TokenError: true, OIDCPath: "/auth/login"},
			[]string{form, button, open, " autofocus>", `role="alert">No &lt;b&gt;entry&lt;/b&gt;.</p>`}, nil},
		"failed callback": {LoginPage{Status: http.StatusUnauthorized, Error: "Failed.", OIDCPath: "/auth/login", Nested: true},
			[]string{form, button, folded, `role="alert">Failed.</p>`}, []string{"autofocus"}},
	} {
		t.Run(name, func(t *testing.T) {
			c.page.TokenPath = "/login"
			rec := httptest.NewRecorder()
			Login(c.page).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/login", nil))
			body := rec.Body.String()
			if rec.Code != c.page.Status {
				t.Errorf("status = %d, want %d", rec.Code, c.page.Status)
			}
			policy, up := CSPForm, ""
			if c.page.Nested {
				policy, up = CSPFormNested, "../"
			}
			checkHeaders(t, rec.Result(), body, policy, "'self'")
			wantAll(t, body, append(c.want, "<h1>Login</h1>", `href="`+up+`icon.svg?v=`+iconVersion,
				`src="`+up+`icon.svg?v=`+iconVersion)...)
			fonts := strings.Count(body, `url("`+up+`fonts/`)
			if fonts != len(fontFiles) || strings.Count(body, "url(") != fonts {
				t.Errorf("%d font URLs under %sfonts/, want all %d", fonts, up, len(fontFiles))
			}
			for _, not := range append(c.not, "<nav", `class="meta"`) {
				if strings.Contains(body, not) {
					t.Errorf("the page carries %s", not)
				}
			}
		})
	}
}

// checkHeaders holds a page to its policy, wantCSP with formAction.
func checkHeaders(t *testing.T, res *http.Response, body, wantCSP, formAction string) {
	t.Helper()
	h := res.Header
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := h.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	csp := h.Get("Content-Security-Policy")
	if csp != wantCSP {
		t.Errorf("CSP = %q", csp)
	}
	for _, want := range []string{"default-src 'none'", "font-src 'self'", "img-src 'self'", "frame-ancestors 'none'",
		"base-uri 'none'", "form-action " + formAction} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %s", want)
		}
	}
	if strings.Contains(csp, "unsafe") || strings.Contains(csp, "script-src") || strings.Contains(csp, "http") {
		t.Errorf("CSP too loose: %s", csp)
	}
	// The hash in the header is the hash of the style the browser gets.
	m := styleRE.FindStringSubmatch(body)
	if len(m) != 2 || strings.Count(body, "<style") != 1 {
		t.Fatal("want exactly one style element")
	}
	sum := sha256.Sum256([]byte(m[1]))
	if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Error("CSP hash does not match the served style")
	}
	if strings.Contains(body, " style=") {
		t.Error("a style attribute: the CSP blocks it")
	}
	if strings.Contains(body, "<script") {
		t.Error("a script element")
	}
	for k, want := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"} {
		if got := h.Get(k); got != want {
			t.Errorf("%s = %q", k, got)
		}
	}
	// No reference off this host: every src and href is relative, but the PR link.
	if regexp.MustCompile(`(src|href)="(https?:)?//`).MatchString(body) {
		t.Error("the page references another host")
	}
}

func TestAssets(t *testing.T) {
	h := Routes(deps(t, nil, nil))
	res, body := get(t, h, "/fonts/SansWebVariable-TextRegular.woff2")
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "font/woff2" || len(body) < 1000 ||
		!strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("font: %d %v, %d bytes", res.StatusCode, res.Header, len(body))
	}
	for _, p := range []string{"/fonts/nope.woff2", "/fonts/..%2Fpage.html", "/elsewhere"} {
		if res, _ := get(t, h, p); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", p, res.StatusCode)
		}
	}
	res, body = get(t, h, "/icon.svg")
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "image/svg+xml" || !strings.HasPrefix(body, "<svg") {
		t.Errorf("icon: %d %v", res.StatusCode, res.Header)
	}
	_, page := get(t, h, "/")
	for _, f := range []string{"SansWebVariable-TextRegular", "SerifWebVariable-TextRegular", "MonoVariableVariable-Regular"} {
		if !strings.Contains(page, "fonts/"+f+".woff2?v="+fontVersion) {
			t.Errorf("page does not load %s", f)
		}
	}
}

func TestStoreErrorIs500(t *testing.T) {
	d := deps(t, []*config.Team{alpha()}, nil)
	_ = d.DB.Close()
	res, body := get(t, Routes(d), "/")
	if res.StatusCode != http.StatusInternalServerError || strings.Contains(body, "sql") {
		t.Errorf("closed db: %d %s", res.StatusCode, body)
	}
}

func TestNextDay(t *testing.T) {
	s := config.Scan{DayStartHour: 2, DayStartMinute: 30}
	for _, c := range []struct {
		now  time.Time
		want string
	}{
		{time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC), "Mon 2026-12-14 02:30, in 1h 30m"},
		{time.Date(2026, 12, 14, 2, 30, 0, 0, time.UTC), "Tue 2026-12-15 02:30, in 24h"},
		{time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC), "Fri 2027-01-01 02:30, in 3h 30m"},
	} {
		if got := nextDay(s, c.now).Text; got != c.want {
			t.Errorf("nextDay(%v) = %q, want %q", c.now, got, c.want)
		}
	}
}

func TestUSD(t *testing.T) {
	for in, want := range map[int64]string{0: "$0.00", 1: "< $0.01", 9_999_999: "< $0.01", 10_000_000: "$0.01",
		1_234_000_000: "$1.23", 1_235_000_000: "$1.24", 120_000_000_000: "$120.00"} {
		if got := usd(in); got != want {
			t.Errorf("usd(%d) = %q, want %q", in, got, want)
		}
	}
}
