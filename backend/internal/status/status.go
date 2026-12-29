// Package status is the read-only status page: per team its configuration,
// its scan days (budget and cost) and its repositories' last scan, findings
// counted by status. Beside it three statistics tabs over the last days:
// findings, cost, operations. Server-rendered from embedded templates, fonts
// and icon embedded too: no page makes a request off this host or runs a
// script.
//
// The Findings tab also lists the findings with their texts, files and quoted
// lines, those not fixed yet among them; the other tabs show figures, states
// and references only. No tab shows a repository profile or a secret, and
// without a login none shows anything. The login page has its look too. The view is built from an allowlist
// of fields; *config.Team never reaches the template.
package status

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// Route patterns, for mounting on the service's mux.
const (
	RoutePage       = "GET /{$}"
	RouteFindings   = "GET /findings"
	RouteCost       = "GET /cost"
	RouteOperations = "GET /operations"
	RouteFont       = "GET /fonts/{name}"
	RouteIcon       = "GET /icon.svg"
)

// DayLimit is how many scan days a team shows.
const DayLimit = 14

// Deps is what the page reads.
type Deps struct {
	DB *sql.DB
	// Teams are the enabled teams, Disabled the rest by slug with the reason
	// (config.Config's two fields).
	Teams    []*config.Team
	Disabled map[string]string
	Scan     config.Scan
	Version  string
	// Now is the clock; times show in its location (time.Now: TZ).
	Now func() time.Time
	// Repos are the team's known repos (run.Runner.Repos: the list its
	// latest scan day made); one without a scan shows as not scanned yet.
	// Nil shows the scanned repos only.
	Repos func(team string) []store.RepoRef
	// Rates is a model profile's list rate, false when none is known. Nil is
	// the vendors' rates as llmwire embeds them.
	Rates func(profile string) (ListRate, bool)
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

//go:embed page.html findings.html cost.html operations.html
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

// pages holds a template per tab, by file name; page.html defines what they
// share.
var pages = template.Must(template.ParseFS(pageHTML, "*.html"))

// noLogin stands in for every tab mounted without a login.
var noLogin = bare(http.StatusForbidden, CSP, "notice", noticeView{
	bareView: bareFrame("Login required", false),
	Text:     "The status page is shown after a login only, and this request came without one.",
})

// Routes serves the tabs, their fonts and their icon under the Route*
// patterns, with kit's security headers and CSP. Without d.User the tabs are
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
	tab(RoutePage, func(d Deps) http.HandlerFunc { return d.page })
	tab(RouteFindings, func(d Deps) http.HandlerFunc { return statsPage(d, "findings", findingsOf) })
	tab(RouteCost, func(d Deps) http.HandlerFunc { return statsPage(d, "cost", costOf) })
	tab(RouteOperations, func(d Deps) http.HandlerFunc { return statsPage(d, "operations", operationsOf) })
	mux.HandleFunc(RouteFont, serveFont)
	mux.HandleFunc(RouteIcon, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		_, _ = w.Write(iconSVG)
	})
	return httpx.Chain(mux, httpx.SecurityHeaders(CSPForm))
}

// bareView is what a page without tabs shows around its text; Up leads from
// it to the directory of the fonts and the icon.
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

func (d Deps) page(w http.ResponseWriter, r *http.Request) {
	v, err := d.view(r.Context())
	if err != nil {
		httpx.ServerError(w, r, err, "status unavailable")
		return
	}
	render(w, r, "page.html", v)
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

// --- view model ---------------------------------------------------------------
//
// Every string is worked out here, so the template only prints.

// frame is what every tab shows around its teams.
type frame struct {
	CSS         template.CSS
	IconVersion string
	Title       string
	Version     string
	NextDay     cell
	MaxCalls    int
	MaxRepos    int
	MaxUSD      string
	Tabs        []tabView
	Rendered    string
	Zone        string
	Account     *accountView
}

// accountView is the header's logout form and the name beside it, "" for
// none.
type accountView struct {
	User, LogoutPath string
}

// tabView is a link of the tab bar, relative: the pages may be served under
// a path prefix.
type tabView struct {
	Label, Href string
	Current     bool
}

type pageView struct {
	frame
	DayLimit int
	Teams    []teamView
}

// cell is a piece of text with its CSS class and tooltip.
type cell struct {
	Text, Class, Title string
}

// teamView is a team as shown: an allowlist of config.Team's fields. A
// secret has no field here to land in.
type teamView struct {
	Slug     string
	Model    string
	Language string
	Scanning bool
	Disabled bool
	Reason   string
	Days     []dayView
	Repos    []repoView
}

// dayView is one scan day; Year is split off the date so a phone can drop
// it.
type dayView struct {
	Year     string
	MonthDay string
	Claimed  string
	Outcome  cell
	Budget   int
	Calls    int
	Cost     string
	Unpriced string
}

type repoView struct {
	Project, Repo string
	State         cell
	Done, Total   int
	Progress      string
	Commit        string
	Branch        string
	When          cell
	Counts        []countView
	PR            prView
}

type countView struct {
	N            int
	Label, Class string
	Title        string
}

type prView struct {
	Text, URL string
}

// tabs are the views in the bar's order; the status page is the directory
// itself.
var tabs = []struct{ name, label, href string }{
	{"status", "Status", "./"},
	{"findings", "Findings", "findings"},
	{"cost", "Cost", "cost"},
	{"operations", "Operations", "operations"},
}

// frame is the named tab's frame at now.
func (d Deps) frame(name string, now time.Time) frame {
	f := frame{
		CSS:         template.CSS(css), //nolint:gosec // G203: our own embedded stylesheet, no input in it
		IconVersion: iconVersion,
		Title:       "maloney",
		Version:     d.Version,
		NextDay:     nextDay(d.Scan, now),
		MaxCalls:    d.Scan.MaxCallsPerDay,
		MaxRepos:    d.Scan.MaxReposPerDay,
		MaxUSD:      usd(d.Scan.MaxNanoUSDPerDay),
		Rendered:    abs(now),
		Zone:        now.Format("MST"),
		Account:     d.account,
	}
	for i, t := range tabs {
		f.Tabs = append(f.Tabs, tabView{Label: t.label, Href: t.href, Current: t.name == name})
		if i > 0 && t.name == name {
			f.Title = t.label + "\u2002·\u2002maloney"
		}
	}
	return f
}

func (d Deps) view(ctx context.Context) (*pageView, error) {
	now := d.Now()
	v := &pageView{frame: d.frame("status", now), DayLimit: DayLimit}
	for _, t := range d.Teams {
		tv := teamView{Slug: t.Slug, Model: t.Model, Language: language(t.Language), Scanning: t.SecurityScan}
		days, err := store.TeamDays(ctx, d.DB, t.Slug, DayLimit)
		if err != nil {
			return nil, err
		}
		for _, day := range days {
			tv.Days = append(tv.Days, dayRow(day, now))
		}
		repos, err := store.RepoStatuses(ctx, d.DB, t.Slug)
		if err != nil {
			return nil, err
		}
		scanned := map[store.RepoRef]bool{}
		for _, rs := range repos {
			tv.Repos = append(tv.Repos, repoRow(rs, t.Forge, now))
			scanned[repoKey(rs.Project, rs.Repo)] = true
		}
		if d.Repos != nil {
			for _, ref := range d.Repos(t.Slug) {
				if k := repoKey(ref.Project, ref.Repo); !scanned[k] {
					scanned[k] = true
					tv.Repos = append(tv.Repos, repoView{Project: ref.Project, Repo: ref.Repo,
						State: cell{Text: "not scanned yet", Class: "off", Title: "held by the team, no scan so far"}})
				}
			}
		}
		v.Teams = append(v.Teams, tv)
	}
	slugs := make([]string, 0, len(d.Disabled))
	for s := range d.Disabled {
		slugs = append(slugs, s)
	}
	slices.Sort(slugs)
	for _, s := range slugs {
		v.Teams = append(v.Teams, teamView{Slug: s, Disabled: true, Reason: d.Disabled[s]})
	}
	return v, nil
}

// repoKey is a repo as compared: project key upper case, slug lower case,
// as the forge compares both.
func repoKey(project, repo string) store.RepoRef {
	return store.RepoRef{Project: strings.ToUpper(project), Repo: strings.ToLower(repo)}
}

func language(l config.Lang) string {
	switch l {
	case config.DE:
		return "German"
	case config.EN:
		return "English"
	}
	return strings.ToUpper(string(l))
}

// nextDay is when the next scan day starts: today's start if still ahead,
// else tomorrow's (time.Date, so a DST change shifts no wall clock).
func nextDay(s config.Scan, now time.Time) cell {
	y, m, dd := now.Date()
	at := time.Date(y, m, dd, s.DayStartHour, s.DayStartMinute, 0, 0, now.Location())
	if !at.After(now) {
		at = time.Date(y, m, dd+1, s.DayStartHour, s.DayStartMinute, 0, 0, now.Location())
	}
	return cell{Text: at.Format("Mon 2006-01-02 15:04") + ", in " + compact(at.Sub(now)), Title: at.Format(time.RFC3339)}
}

func dayRow(d store.DayStatus, now time.Time) dayView {
	v := dayView{MonthDay: d.Day, Budget: d.BudgetCalls, Calls: d.Calls, Claimed: "started " + abs(d.ClaimedAt.In(now.Location()))}
	if y, md, ok := strings.Cut(d.Day, "-"); ok {
		v.Year, v.MonthDay = y, md
	}
	if d.FinishedAt != nil {
		v.Claimed += ", finished " + abs(d.FinishedAt.In(now.Location()))
	}
	v.Outcome = outcome(d)
	v.Cost = "–"
	if d.Calls > d.UnpricedCalls {
		v.Cost = usd(d.CostNanoUSD)
	}
	if d.UnpricedCalls > 0 {
		v.Unpriced = fmt.Sprintf("+ %d unpriced", d.UnpricedCalls)
	}
	return v
}

func outcome(d store.DayStatus) cell {
	if d.Outcome == nil {
		if d.FinishedAt == nil {
			return cell{Text: "in progress", Class: "run"}
		}
		return cell{Text: "finished"}
	}
	switch *d.Outcome {
	case store.DayBudgetSpent:
		return cell{Text: "budget spent", Class: "on", Title: "the day's calls are used up"}
	case store.DayRepoLimit:
		return cell{Text: "repo limit", Class: "on", Title: "the day's repositories were scanned or got a report pull request, calls left over"}
	case store.DayCostLimit:
		return cell{Text: "cost limit", Class: "on",
			Title: "the day's spend reached the cost limit, calls left over; a running scan goes on the next day"}
	case store.DayNothingToScan:
		return cell{Text: "nothing to scan", Title: "every repository was skipped before the budget ran out"}
	case store.DayFailed:
		return cell{Text: "failed", Class: "bad", Title: "the day ended on an error; the log says which"}
	case store.DayModelFailed:
		return cell{Text: "model failed", Class: "bad",
			Title: "a model call failed and ended the day; the scan goes on the next day"}
	case store.DayForgeFailed:
		return cell{Text: "forge failed", Class: "bad",
			Title: "the forge refused the running scan's repository; the scan is tried again the next day"}
	case store.DayInterrupted:
		return cell{Text: "interrupted", Class: "warn",
			Title: "still open when the next day started (a shutdown); its scan went on the next day"}
	}
	return cell{Text: *d.Outcome}
}

// usd is nano USD as dollars: cents, or "< $0.01" for a priced sliver.
func usd(nano int64) string {
	if nano > 0 && nano < 10_000_000 {
		return "< $0.01"
	}
	cents := (nano + 5_000_000) / 10_000_000
	return "$" + strconv.FormatInt(cents/100, 10) + "." + fmt.Sprintf("%02d", cents%100)
}

func repoRow(rs store.RepoStatus, f config.Forge, now time.Time) repoView {
	s := rs.LastScan
	v := repoView{Project: rs.Project, Repo: rs.Repo, Commit: shortSHA(s.CommitID), Branch: s.Branch}
	at := s.UpdatedAt
	if s.FinishedAt != nil {
		at = *s.FinishedAt
	}
	v.When = cell{Text: ago(at, now), Title: abs(at.In(now.Location()))}
	switch s.Status {
	case store.ScanRunning:
		v.State = cell{Text: "running", Class: "run"}
		v.Done, v.Total = s.FilesScanned+s.FilesSkipped, s.FilesTotal
		if v.Total > 0 {
			v.Progress = fmt.Sprintf("%d of %d files", v.Done, v.Total)
		}
		if s.FailedAttempts > 0 {
			v.State.Title = fmt.Sprintf("%d failed attempts at the cursor", s.FailedAttempts)
		}
	case store.ScanCompleted:
		v.State = cell{Text: "completed", Class: "on"}
		if s.EndReason != nil && *s.EndReason == store.EndChunkLimit {
			v.State = cell{Text: "chunk limit", Class: "warn",
				Title: fmt.Sprintf("completed at the chunk limit after %d of %d files", s.FilesScanned+s.FilesSkipped,
					s.FilesTotal)}
		}
	case store.ScanAbandoned:
		v.State = cell{Text: "abandoned", Class: "bad"}
		if s.EndReason != nil {
			v.State.Title = endReason(*s.EndReason)
		}
	case store.ScanTooLarge:
		v.State = cell{Text: "too large", Class: "warn", Title: "over the clone size limit"}
	default:
		v.State = cell{Text: s.Status}
	}
	v.Counts = counts(rs.Findings)
	if p := rs.LivePR; p != nil {
		v.PR = prView{Text: "opening"}
		if p.PRID != nil {
			v.PR = prView{Text: "PR #" + strconv.Itoa(*p.PRID), URL: f.PRURL(rs.Project, rs.Repo, *p.PRID)}
		}
	}
	return v
}

func endReason(r string) string {
	switch r {
	case store.EndHeadMoved:
		return "the clone lost the scanned commit and the branch had moved on"
	case store.EndTooManyFailures:
		return "too many failures in a row"
	case store.EndRepoGone:
		return "the repository is gone"
	case store.EndBranchGone:
		return "the branch is gone"
	case store.EndTooLarge:
		return "over the clone size limit"
	}
	return r
}

// statusCounts are the finding states as shown, in order.
var statusCounts = []struct{ status, label, class, title string }{
	{store.FindingCritical, "critical", "crit", "judged critical"},
	{store.FindingNotCritical, "not critical", "", "judged real but not critical"},
	{store.FindingUnjudged, "unjudged", "", "kept, waiting for the judge"},
	{store.FindingJudgedDropped, "dropped", "", "dropped by the judge"},
	{store.FindingRepeat, "repeat", "", "seen before, inherits the earlier verdict"},
	{store.FindingDroppedValidation, "invalid", "", "dropped in validation (evidence not found, secret in text, ...)"},
	{store.FindingMuted, "muted", "muted", "marked a false positive in a report PR"},
}

// counts are the non-zero finding counts.
func counts(by map[string]int) []countView {
	var out []countView
	for _, s := range statusCounts {
		if n := by[s.status]; n > 0 {
			out = append(out, countView{N: n, Label: s.label, Class: s.class, Title: s.title})
		}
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

// abs is the time for a tooltip, in the clock's zone.
func abs(t time.Time) string {
	return t.Format("2006-01-02 15:04 MST")
}
