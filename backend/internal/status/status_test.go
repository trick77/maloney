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
	"slices"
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

func TestPRLinkOnGitHub(t *testing.T) {
	tm := alpha()
	tm.Forge = config.Forge{Kind: config.KindGitHub, BaseURL: "https://github.com", Username: "bot"}
	d := deps(t, []*config.Team{tm}, nil)
	seedAlpha(t, &d)
	_, body := get(t, Routes(d), "/?team=alpha")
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
		{"/", `<b>12</b>in no report PR`},
		{"/?team=alpha", "<b>2</b>critical"},
		{"/findings?team=alpha", `<span class="l">Unknown</span>`},
		{"/cost?team=alpha", tileOf("Total", "$1.75")},
		{"/operations?team=alpha", tileOf("Repositories scanned", `1<span class="of"> of 4</span>`)},
	} {
		_, body := get(t, Routes(d), tab.path)
		if strings.HasPrefix(tab.path, "/findings") {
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
	if !strings.Contains(body, `<span class="name">pasted</span>`) || !strings.Contains(body, "is not a variable name") {
		t.Fatalf("page lacks the disabled team and its reason: %s", body)
	}
	for _, path := range tabPaths {
		if _, body := get(t, h, path); strings.Contains(body, "LEAKCHECK") {
			t.Errorf("%s carries the pasted token", path)
		}
	}
}

var styleRE = regexp.MustCompile(`(?s)<style>(.*?)</style>`)

var prLinkRE = regexp.MustCompile(`<a href="https://bitbucket\.example\.com/[^"]*"`)

// tabPaths are alpha's four tabs.
var tabPaths = []string{"/?team=alpha", "/findings?team=alpha", "/cost?team=alpha", "/operations?team=alpha"}

func TestHeaders(t *testing.T) {
	d := deps(t, []*config.Team{alpha(), {Slug: "beta", Language: config.DE}}, nil)
	seedAlpha(t, &d)
	seedCosts(seeder{t: t, db: d.DB}, "beta")
	for _, path := range append([]string{"/", "/?team=beta", "/cost?team=beta"}, tabPaths...) {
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
	paths := append([]string{"/"}, tabPaths...)
	for _, path := range paths {
		if _, body := get(t, Routes(d), path); !strings.Contains(body, "alpha") {
			t.Fatalf("%s behind the login lacks the team: nothing to hide", path)
		}
	}
	d.User = nil
	h := Routes(d)
	for _, path := range append(paths, "/?team=nope", "/cost", "/evals", "/evals?run=nope", "/evals/run.json", "/evals/run.json?run=2026-12-29-3") {
		t.Run(path, func(t *testing.T) {
			res, body := get(t, h, path)
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("status %d, want 403", res.StatusCode)
			}
			checkHeaders(t, res, body, CSP, "'none'")
			wantAll(t, body, "<h1>Login required</h1>", `href="icon.svg?v=`+iconVersion,
				`<a class="wordmark" href="./">Maloney</a>`, `url("fonts/`)
			_, main, _ := strings.Cut(body, "</style>")
			if regexp.MustCompile(`>[^<]*\d[^<]*<`).MatchString(main) {
				t.Errorf("a figure: %s", main)
			}
			for _, not := range []string{"alpha", "gamma", "gpt-5.5", "1.2.3", "PAY", "BACKEND_", "<nav", "<form", "<section", "<table", "<img"} {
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
	const form = `<form method="post" action="/logout"><button class="signout">Log out</button></form>`
	d := deps(t, []*config.Team{alpha()}, nil)
	seedAlpha(t, &d)
	d.User = func(r *http.Request) string { return r.Header.Get("X-Test-User") }
	h := Routes(d)
	for _, path := range append([]string{"/", "/evals"}, tabPaths...) {
		for _, c := range []struct{ user, want string }{
			{"jane@example.com", `<span class="user-name" title="jane@example.com">jane@example.com</span>`},
			{"<script>x</script>", `">&lt;script&gt;x&lt;/script&gt;</span>`},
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
				if strings.Contains(body, `class="user-name"`) != (c.user != "") {
					t.Error("a name element without a name, or none with one")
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
			policy, up, home := CSPForm, "", "./"
			if c.page.Nested {
				policy, up, home = CSPFormNested, "../", "../"
			}
			checkHeaders(t, rec.Result(), body, policy, "'self'")
			wantAll(t, body, append(c.want, "<h1>Login</h1>", `href="`+up+`icon.svg?v=`+iconVersion,
				`<a class="wordmark" href="`+home+`">Maloney</a>`)...)
			fonts := strings.Count(body, `url("`+up+`fonts/`)
			if fonts != len(fontFiles) || strings.Count(body, "url(") != fonts {
				t.Errorf("%d font URLs under %sfonts/, want all %d", fonts, up, len(fontFiles))
			}
			for _, not := range append(c.not, "<nav", `class="user"`) {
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
		want cell
	}{
		{time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC), cell{Text: "today, 02:30", Title: "in 1h 30m, 2026-12-14 02:30 UTC"}},
		{time.Date(2026, 12, 14, 2, 30, 0, 0, time.UTC), cell{Text: "tomorrow, 02:30", Title: "in 24h, 2026-12-15 02:30 UTC"}},
		{time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC), cell{Text: "tomorrow, 02:30", Title: "in 3h 30m, 2027-01-01 02:30 UTC"}},
	} {
		if got := nextDay(s, c.now); got != c.want {
			t.Errorf("nextDay(%v) = %+v, want %+v", c.now, got, c.want)
		}
	}
}

func TestWhen(t *testing.T) {
	for back, want := range map[time.Duration]string{0: "Just now", -time.Minute: "Just now", 12 * time.Minute: "12 min ago",
		3 * time.Hour: "Today, 07:00", 12 * time.Hour: "Yesterday, 22:00", 34*time.Hour + time.Minute: "Dec 12",
		365 * 24 * time.Hour: "Dec 14, 2025"} {
		if got := when(t0.Add(-back), t0); got != want {
			t.Errorf("when(%v ago) = %q, want %q", back, got, want)
		}
	}
}

func TestWordsAndNumbers(t *testing.T) {
	for _, c := range [][2]string{{thousands(0), "0"}, {thousands(999), "999"}, {thousands(1000), "1,000"},
		{thousands(1_234_567), "1,234,567"}, {words(0), "no"}, {words(10), "ten"}, {words(11), "11"},
		{capital(""), ""}, {capital("über"), "Über"}, {capital("PR"), "PR"}} {
		if c[0] != c[1] {
			t.Errorf("got %q, want %q", c[0], c[1])
		}
	}
}

// Parts have the cents of their sum, the largest remainder the first one over.
func TestAllot(t *testing.T) {
	const c = nanoPerCent
	for _, tc := range []struct {
		name  string
		nanos []int64
		want  []string
	}{
		{"rounded one by one a cent over", []int64{9_69*c + c*6/10, 2_39*c + c*5/10, 87*c + c*5/10}, []string{"$9.70", "$2.40", "$0.87"}},
		{"rounded one by one a cent short", []int64{c * 14 / 10, c * 14 / 10, c * 14 / 10}, []string{"$0.02", "$0.01", "$0.01"}},
		{"slivers", []int64{c / 2, 0, c / 2, c / 3}, []string{"$0.01", "$0.00", "< $0.01", "< $0.01"}},
		{"under a cent in all", []int64{c / 2, c / 4}, []string{"< $0.01", "< $0.01"}},
		{"none", nil, nil},
	} {
		var got []string
		var sum money
		var nano int64
		for i, m := range allot(tc.nanos) {
			got, sum, nano = append(got, m.String()), sum.add(m), nano+tc.nanos[i]
		}
		if !slices.Equal(got, tc.want) || sum.String() != usd(nano) {
			t.Errorf("%s: %q adding up to %s, want %q and %s", tc.name, got, sum, tc.want, usd(nano))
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
