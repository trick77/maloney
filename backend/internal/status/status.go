// Package status is the read-only status page: an overview of all teams, per
// team four tabs: its repositories' coverage and daily runs (Scans), and over
// the last days its findings, operations and cost; and beside the teams the
// recorded eval runs of the prompts (Evals), those shipped and those made on
// this instance, whose result files it also hands out. Server-rendered from
// embedded templates, fonts and icon embedded too: no page makes a request off
// this host or runs a script.
//
// In github mode (Deps.Single) the same tabs are of the repositories alone:
// no overview, no team in a text or a link. For a scan-only team
// (config.Team.ScanOnly) they leave out what it never has: report PRs and
// mutes.
//
// The Findings tab also lists the findings with their texts, files and quoted
// lines, those not fixed yet among them; the Evals page has the invented code
// of the corpus and names the model each recorded run asked, which for a run
// made on this instance is a team's, though not whose. The other pages show
// figures, states and references only, no team's model. No page shows a
// repository profile or a secret, and without a login none shows anything. The
// login page has its look too. The view is built from an allowlist of fields; *config.Team never
// reaches the template.
package status

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html/template"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/store"
)

// Route patterns, for mounting on the service's mux. Each tab takes its team
// as ?team=<slug>; RoutePage without one is the overview. RouteEvals is of no
// team, RouteEvalsRun the result file of one of its runs. With Deps.Single none
// takes a team, and RoutePage is Scans.
const (
	RoutePage       = "GET /{$}"
	RouteFindings   = "GET /findings"
	RouteCost       = "GET /cost"
	RouteOperations = "GET /operations"
	RouteEvals      = "GET /evals"
	RouteEvalsRun   = "GET /evals/run.json"
	RouteFont       = "GET /fonts/{name}"
	RouteIcon       = "GET /icon.svg"
)

// Deps is what the page reads.
type Deps struct {
	DB *sql.DB
	// Teams are the enabled teams, Disabled the rest by slug with the reason
	// (config.Config's two fields).
	Teams    []*config.Team
	Disabled map[string]string
	// Single is the one team of the github mode, which the pages never name:
	// there are only repositories. Set, "/" is its Scans tab, no link has a
	// team, one in a request is ignored, and Teams and Disabled are not read.
	Single  *config.Team
	Scan    config.Scan
	Version string
	// Now is the clock; times show in its location (time.Now: TZ).
	Now func() time.Time
	// Repos are the team's known repos (run.Runner.Repos: the list its
	// latest scan day made); one without a scan shows as not scanned yet.
	// Nil shows the scanned repos only.
	Repos func(team string) []store.RepoRef
	// Unlisted are the keys of the projects that list is missing because the
	// forge failed and no earlier listing could stand in (run.Runner.Unlisted):
	// their scanned repos count as the team's still. Nil is none.
	Unlisted func(team string) []string
	// Evals are the eval runs made on this instance; nil shows the shipped
	// ones only.
	Evals *evals.Dir
	// User is the logged-in user's name for the request, shown beside the
	// logout button. Nil: the tabs were mounted without a login, and each
	// answers with a notice in place of the teams.
	User func(r *http.Request) string
	// LogoutPath is where the logout form posts.
	LogoutPath string

	// BrowseURL is a file's page on the team's forge at commit, at line; ""
	// or a nil func is no link.
	BrowseURL func(t *config.Team, project, repo, path, commit string, line int) string

	// account and filter are the request's, set by forRequest.
	account *accountView
	filter  listFilter
}

// forRequest is d for one request, its user looked up and its filter read.
func (d Deps) forRequest(r *http.Request) Deps {
	if d.User != nil {
		d.account = &accountView{User: d.User(r), LogoutPath: d.LogoutPath}
	}
	d.filter = filterOf(r.URL.Query())
	return d
}

//go:embed page.html overview.html scans.html findings.html cost.html operations.html evals.html
var pageHTML embed.FS

//go:embed page.css
var pageCSS string

//go:embed icon.svg
var iconSVG []byte

//go:embed fonts/*.woff2
var fonts embed.FS

// fontFiles are the fonts by file name; fontVersion goes into their URLs:
// they are cached for a year, a changed file needs a new URL. iconVersion
// likewise.
var fontFiles, fontVersion = func() (map[string][]byte, string) {
	files := map[string][]byte{}
	h := sha256.New()
	ents, _ := fonts.ReadDir("fonts")
	for _, e := range ents {
		b, _ := fonts.ReadFile("fonts/" + e.Name())
		files[e.Name()] = b
		h.Write(b)
	}
	return files, hex.EncodeToString(h.Sum(nil))[:10]
}()

var iconVersion = func() string {
	h := sha256.Sum256(iconSVG)
	return hex.EncodeToString(h[:5])
}()

// css is the one inline style all tabs share, allowed by its hash in CSP: no
// 'unsafe-inline', no style attribute anywhere, no script.
var css = strings.ReplaceAll(pageCSS, "@v@", fontVersion)

// nestedCSS is css for a page one level down, under /auth/: its font URLs
// are relative, and base-uri 'none' rules out a <base>.
var nestedCSS = strings.ReplaceAll(css, `url("fonts/`, `url("../fonts/`)

// CSPForm is the Content-Security-Policy of the tabs and the login page:
// nothing but their own fonts and icon, the one inline style by hash, and
// their form's post to this host. CSP is that of the notice in the tabs'
// place, which has no form; CSPFormNested that of the login page one level
// down.
var (
	CSP           = csp(css, "'none'")
	CSPForm       = csp(css, "'self'")
	CSPFormNested = csp(nestedCSS, "'self'")
)

func csp(style, formAction string) string {
	h := sha256.Sum256([]byte(style))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'; " +
		"font-src 'self'; img-src 'self'; base-uri 'none'; form-action " + formAction + "; frame-ancestors 'none'"
}

// pages holds a template per page, by file name; page.html defines what they
// share.
var pages = template.Must(template.New("").Funcs(template.FuncMap{"cap": capital}).ParseFS(pageHTML, "*.html"))

// noLogin stands in for every tab mounted without a login.
var noLogin = bare(http.StatusForbidden, CSP, "notice", noticeView{
	bareView: bareFrame("Login required", false),
	Text:     "The status page is shown after a login only, and this request came without one.",
})

// Routes serves the pages, their fonts and their icon under the Route*
// patterns, with kit's security headers and CSP. Without d.User the pages are
// noLogin: whoever mounts them cannot serve a team's data in the open.
func Routes(d Deps) http.Handler {
	mux := http.NewServeMux()
	tab := func(pattern string, h func(Deps) http.HandlerFunc) {
		if d.User == nil {
			mux.Handle(pattern, noLogin)
			return
		}
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { h(d.forRequest(r))(w, r) })
	}
	tab(RoutePage, func(d Deps) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if d.Single == nil && r.URL.Query().Get("team") == "" {
				d.overview(w, r)
				return
			}
			teamPage(d, "scans", scansOf)(w, r)
		}
	})
	tab(RouteFindings, func(d Deps) http.HandlerFunc { return teamPage(d, "findings", findingsOf) })
	tab(RouteCost, func(d Deps) http.HandlerFunc { return teamPage(d, "cost", costOf) })
	tab(RouteOperations, func(d Deps) http.HandlerFunc { return teamPage(d, "operations", operationsOf) })
	ref := shippedRef()
	tab(RouteEvals, func(d Deps) http.HandlerFunc { return d.evals(ref, d.Evals.Recorded) })
	tab(RouteEvalsRun, func(d Deps) http.HandlerFunc { return d.evalsFile })
	mux.HandleFunc(RouteFont, serveFont)
	mux.HandleFunc(RouteIcon, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		_, _ = w.Write(iconSVG)
	})
	return httpx.Chain(mux, httpx.SecurityHeaders(CSPForm))
}

// bareView is what a page beside the teams shows around its text; Up leads
// from it to the directory of the fonts, the icon and the overview.
type bareView struct {
	Title       string
	CSS         template.CSS
	IconVersion string
	Up          string
}

// bareFrame is the frame of a page beside the tabs, or one level below them.
func bareFrame(title string, nested bool) bareView {
	v := bareView{Title: title, CSS: template.CSS(css), IconVersion: iconVersion} //nolint:gosec // G203: our own embedded stylesheet, no input in it
	if nested {
		v.CSS, v.Up = template.CSS(nestedCSS), "../" //nolint:gosec // G203: as above
	}
	return v
}

// bare answers any method with the named template on v.
func bare(code int, policy, name string, v any) http.Handler {
	return httpx.Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderStatus(w, r, code, name, v)
	}), httpx.SecurityHeaders(policy))
}

type noticeView struct {
	bareView
	Text string
}

// LoginPage is the login page in the status page's look: the admin token's
// form, behind the provider's button when there is one.
type LoginPage struct {
	Status int
	// Error is one sentence above the form, "" for none.
	Error string
	// TokenError: the error is the token form's, so it stands open beside the
	// provider's button too.
	TokenError bool
	// TokenPath is where the form posts, field "token". OIDCPath starts the
	// provider's login, "" while there is none: a link, because the policy
	// lets no form leave this host, a redirect included.
	TokenPath, OIDCPath string
	// Nested: answered one level below the tabs (/auth/x), the fonts and the
	// icon at "../".
	Nested bool
}

type loginView struct {
	bareView
	LoginPage
}

// Login answers any method with p.
func Login(p LoginPage) http.Handler {
	policy := CSPForm
	if p.Nested {
		policy = CSPFormNested
	}
	return bare(p.Status, policy, "login", loginView{bareView: bareFrame("Login", p.Nested), LoginPage: p})
}

func serveFont(w http.ResponseWriter, r *http.Request) {
	b, ok := fontFiles[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(b)
}

// render answers with the named template on v, whole or not at all.
func render(w http.ResponseWriter, r *http.Request, name string, v any) {
	renderStatus(w, r, http.StatusOK, name, v)
}

func renderStatus(w http.ResponseWriter, r *http.Request, code int, name string, v any) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, v); err != nil {
		httpx.ServerError(w, r, err, "status unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

// teamView is a team's tab: the frame and what the tab shows of the team. The
// team itself reaches the template as its slug alone.
type teamView[T any] struct {
	frame
	Slug string
	Tab  T
}

// teamPage serves the named tab of the team the request names: read gives its
// figures and the sentence under its name. A team that is missing, disabled or
// not configured leads to the overview, which lists the teams there are and
// why one is disabled.
func teamPage[T any](d Deps, name string, read func(context.Context, Deps, *config.Team, time.Time) (T, []span, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t := d.team(r.URL.Query().Get("team"))
		if t == nil {
			// Relative, as every link is: the pages may be served under a path
			// prefix, which http.Redirect would resolve away.
			w.Header().Set("Location", "./")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		now := d.Now()
		v, lede, err := read(r.Context(), d, t, now)
		if err != nil {
			httpx.ServerError(w, r, err, "status unavailable")
			return
		}
		next, err := d.nextRun(r.Context(), t, now)
		if err != nil {
			httpx.ServerError(w, r, err, "status unavailable")
			return
		}
		render(w, r, name+".html", teamView[T]{frame: d.teamFrame(name, t, next, lede, now), Slug: t.Slug, Tab: v})
	}
}

// team is the enabled team slug names, nil for none; Single whatever it names.
// So with Single no tab redirects: "./" would be Scans, and redirect to itself.
func (d Deps) team(slug string) *config.Team {
	if d.Single != nil {
		return d.Single
	}
	for _, t := range d.Teams {
		if t.Slug == slug {
			return t
		}
	}
	return nil
}

// --- view model ---------------------------------------------------------------
//
// Every string is worked out here, so the template only prints.

// frame is what every page shows around its content: the top bar, the title
// area and the note at the foot.
type frame struct {
	CSS         template.CSS
	IconVersion string
	Title       string
	Tabs        []tabView
	Account     *accountView
	// Crumb: the page is a team's, with a link back to the overview.
	Crumb bool
	// Teamless is Deps.Single, for the few texts the templates hold.
	Teamless bool
	Headline string
	Pill     cell
	// Next is when the next run starts, zero when none will.
	Next cell
	// Facts stand beside the headline.
	Facts [][]span
	Lede  []span
	Note  string
}

// accountView is the header's logout form and the name beside it, "" for
// none.
type accountView struct {
	User, LogoutPath string
}

// tabView is a link of the nav or of a filter, relative: the pages may be
// served under a path prefix.
type tabView struct {
	Label, Href string
	Current     bool
}

// cell is a piece of text with its CSS class and tooltip.
type cell struct {
	Text, Class, Title string
}

// span is a piece of a sentence; Class is classBold, classBad, classCode or ""
// for plain text.
type span struct {
	Text, Class string
}

const (
	classBold = "b"
	classBad  = "bad"
	classCode = "code"
)

func plain(format string, args ...any) span { return span{Text: fmt.Sprintf(format, args...)} }
func strong(format string, args ...any) span {
	return span{Text: fmt.Sprintf(format, args...), Class: classBold}
}

// tabs are a team's views in the nav's order; Scans is the directory itself.
var tabs = []struct{ name, label, path string }{
	{"scans", "Scans", "./"},
	{"findings", "Findings", "findings"},
	{"operations", "Operations", "operations"},
	{"cost", "Cost", "cost"},
}

// evalsTab is the page of no team, in the nav of every page.
const evalsTab, evalsPath = "Evals", "evals"

// nav are the links to the views, current the name of the one shown: the
// team's tabs, or for nil the overview, and the Evals page.
func (d Deps) nav(t *config.Team, current string) []tabView {
	var out []tabView
	if t == nil {
		out = append(out, tabView{Label: "Teams", Href: "./", Current: current != evalsPath})
	} else {
		for _, tab := range tabs {
			out = append(out, tabView{Label: tab.label, Href: d.href(t, tab.path, nil, ""), Current: tab.name == current})
		}
	}
	return append(out, tabView{Label: evalsTab, Href: evalsPath, Current: current == evalsPath})
}

// href is the team's page at path with query and fragment. Every link to a
// team's page is built here, so that none has a team with Single.
func (d Deps) href(t *config.Team, path string, query url.Values, fragment string) string {
	q := url.Values{}
	maps.Copy(q, query)
	if d.Single == nil {
		q.Set("team", t.Slug)
	}
	u := url.URL{Path: path, RawQuery: q.Encode(), Fragment: fragment}
	return u.String()
}

func (d Deps) baseFrame() frame {
	return frame{
		CSS:         template.CSS(css), //nolint:gosec // G203: our own embedded stylesheet, no input in it
		IconVersion: iconVersion,
		Title:       "Maloney",
		Account:     d.account,
		Teamless:    d.Single != nil,
	}
}

// teamFrame is the frame of the team's named tab at now.
func (d Deps) teamFrame(name string, t *config.Team, next cell, lede []span, now time.Time) frame {
	f := d.baseFrame()
	f.Crumb, f.Headline, f.Next, f.Lede = true, t.Slug, next, lede
	of := t.Slug + "\u2002·\u2002"
	if d.Single != nil {
		f.Crumb, f.Headline, of = false, "All repositories", ""
	}
	f.Pill = scanningPill(t)
	f.Tabs = d.nav(t, name)
	for _, tab := range tabs {
		if tab.name == name {
			f.Title = tab.label + "\u2002·\u2002" + of + "Maloney"
		}
	}
	// The Scans page has the limits beside its daily runs, the Findings page
	// shows the texts itself.
	f.Note = d.note(now, name != "scans", name == "scans" || name == "cost")
	return f
}

func scanningPill(t *config.Team) cell {
	if t.SecurityScan {
		return cell{Text: "Scanning on", Class: "on"}
	}
	return cell{Text: "Scanning off", Class: "off"}
}

// note is the line at a page's foot. counts: the page shows no finding's text.
func (d Deps) note(now time.Time, limits, counts bool) string {
	var parts []string
	if limits {
		parts = append(parts, d.wording().limits+strings.Join(d.limits(), ", ")+".")
	}
	parts = append(parts, "Rendered "+now.Format("Jan 2, 15:04")+", times in "+now.Format("MST")+".")
	if counts {
		parts = append(parts, d.wording().counts)
	}
	return strings.Join(append(parts, "Version "+d.Version+"."), " ")
}

// limits are the three limits of a team's scan day.
func (d Deps) limits() []string {
	return []string{fmt.Sprintf("%d budget %s", d.Scan.MaxCallsPerDay, plural(d.Scan.MaxCallsPerDay, "call", "calls")),
		fmt.Sprintf("%d %s", d.Scan.MaxReposPerDay, plural(d.Scan.MaxReposPerDay, "repository", "repositories")),
		usd(d.Scan.MaxNanoUSDPerDay)}
}

// scanDays are the scan day now falls in, by the name the runner gives it
// (the date it started on), and when the next one starts; time.Date, so a DST
// change shifts no wall clock.
func scanDays(s config.Scan, now time.Time) (current string, next time.Time) {
	y, m, dd := now.Date()
	start := func(dd int) time.Time {
		return time.Date(y, m, dd, s.DayStartHour, s.DayStartMinute, 0, 0, now.Location())
	}
	if now.Before(start(dd)) {
		return start(dd - 1).Format(time.DateOnly), start(dd)
	}
	return start(dd).Format(time.DateOnly), start(dd + 1)
}

// nextDay is when the next daily run starts: later today or tomorrow.
func nextDay(s config.Scan, now time.Time) cell {
	_, at := scanDays(s, now)
	day := "tomorrow"
	if sameDay(at, now) {
		day = "today"
	}
	return cell{Text: day + ", " + at.Format("15:04"), Title: "in " + compact(at.Sub(now)) + ", " + abs(at)}
}

func sameDay(a, b time.Time) bool { return a.Format(time.DateOnly) == b.Format(time.DateOnly) }

// criticalLede says how many critical findings are open and where they wait,
// and how many the count leaves out with their repositories: a repository is
// off the list as well when the team's token lost sight of it. Without prs, for
// a scan-only team, they wait nowhere but here.
func criticalLede(f store.OpenCriticalFigures, w wording, prs bool) []span {
	if f.LeftOut == 0 {
		return heldLede(f, prs)
	}
	rest := plain(" %s open in %d %s.", plural(f.LeftOut, "is", "are"), f.LeftOutRepos,
		plural(f.LeftOutRepos, w.offListOne, w.offListMany))
	if f.N == 0 {
		return []span{plain("No critical finding is open in a listed repository. "), strong("%d", f.LeftOut), rest}
	}
	return append(heldLede(f, prs), plain(" "), strong("%d more", f.LeftOut), rest)
}

// heldLede is criticalLede for the repositories the team holds.
func heldLede(f store.OpenCriticalFigures, prs bool) []span {
	if f.N == 0 {
		return []span{plain("No critical finding is open.")}
	}
	what := span{Text: fmt.Sprintf("%d critical %s", f.N, plural(f.N, "finding", "findings")), Class: classBad}
	if !prs {
		return []span{what, plain(" %s open.", plural(f.N, "is", "are"))}
	}
	switch f.InPRs {
	case f.N:
		return []span{what, plain(" %s in %d report %s.", plural(f.N, "waits", "wait"), f.PRs, plural(f.PRs, "PR", "PRs"))}
	case 0:
		return []span{what, plain(" %s open, in no open report PR.", plural(f.N, "is", "are"))}
	}
	return []span{what, plain(" are open, %d of them in %d report %s.", f.InPRs, f.PRs, plural(f.PRs, "PR", "PRs"))}
}

// nanoPerCent is a cent in nano USD.
const nanoPerCent = 10_000_000

// usd is nano USD as dollars: cents, or "< $0.01" for a priced sliver.
func usd(nano int64) string { return money{nano: nano, cents: toCents(nano)}.String() }

// toCents rounds nano USD, a sliver under a cent to none.
func toCents(nano int64) int64 {
	if nano < nanoPerCent {
		return 0
	}
	return (nano + nanoPerCent/2) / nanoPerCent
}

// money is an amount and the cents it is shown with.
type money struct{ nano, cents int64 }

func (m money) add(o money) money { return money{m.nano + o.nano, m.cents + o.cents} }

func (m money) String() string {
	if m.cents == 0 && m.nano > 0 {
		return "< $0.01"
	}
	return "$" + strconv.FormatInt(m.cents/100, 10) + "." + fmt.Sprintf("%02d", m.cents%100)
}

// allot gives parts shown beside their sum cents that add up to the sum's:
// each its whole cents, and those left one by one to the largest remainders,
// of equal ones to the first.
func allot(nanos []int64) []money {
	out, order := make([]money, len(nanos)), make([]int, len(nanos))
	var sum, given int64
	for i, n := range nanos {
		out[i], order[i] = money{n, n / nanoPerCent}, i
		sum, given = sum+n, given+out[i].cents
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(nanos[b]%nanoPerCent, nanos[a]%nanoPerCent) })
	for _, i := range order[:toCents(sum)-given] {
		out[i].cents++
	}
	return out
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

// compact is a duration for people: "<1m", "42m", "5h", "1h 40m", "3d".
func compact(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "<1m"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + "m"
	case d < 10*time.Hour:
		h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
		if m == 0 {
			return strconv.Itoa(h) + "h"
		}
		return fmt.Sprintf("%dh %dm", h, m)
	case d < 48*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + "h"
	}
	return strconv.Itoa(int(d/(24*time.Hour))) + "d"
}

// ago is "42m ago" against now; "just now" for a time not before it.
func ago(t, now time.Time) string {
	if !t.Before(now) {
		return "just now"
	}
	return compact(now.Sub(t)) + " ago"
}

// when is a time in a table: "12 min ago" within the hour, then "Today,
// 02:14", "Yesterday, 02:31" and "Dec 26".
func when(t, now time.Time) string {
	t = t.In(now.Location())
	switch d := now.Sub(t); {
	case d < time.Minute:
		return "Just now"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " min ago"
	case sameDay(t, now):
		return "Today, " + t.Format("15:04")
	case sameDay(t, now.AddDate(0, 0, -1)):
		return "Yesterday, " + t.Format("15:04")
	case t.Year() != now.Year():
		return t.Format("Jan 2, 2006")
	}
	return t.Format("Jan 2")
}

// abs is the time for a tooltip, in the clock's zone.
func abs(t time.Time) string {
	return t.Format("2006-01-02 15:04 MST")
}

// shortDay is a stored scan day for people: "Dec 26".
func shortDay(day string) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return day
	}
	return t.Format("Jan 2")
}

// capital is s with its first letter in upper case: how a label that stands on
// its own begins.
func capital(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// thousands is n with a comma every three digits.
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// words is a small number in a sentence, spelled out up to ten.
func words(n int) string {
	small := []string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"}
	if n >= 0 && n < len(small) {
		return small[n]
	}
	return thousands(n)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
