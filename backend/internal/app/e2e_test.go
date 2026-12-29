package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/github"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

const (
	e2eSecret = "e2e-webhook-secret-LEAKCHECK"
	e2eKey    = "e2e-gateway-key-LEAKCHECK"
)

// clockAt is a settable clock.
type clockAt struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clockAt) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clockAt) set(t time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }

// e2e is the app main builds, served over the fakes for one team, "e2e".
type e2e struct {
	f *fakes.Server
	// forge serves the fakes, app the app.
	forge, app *httptest.Server
	a          *App
	served     *config.Team
	clock      *clockAt
	logs       *logBuf
}

// newE2E builds the app for a team on the fake forge of the given kind; the
// clock stands at the first scan day, 2026-12-14.
func newE2E(t *testing.T, kind string, projects ...config.ProjectScope) *e2e {
	t.Helper()
	return newE2EWith(t, func(*config.Scan) {}, kind, projects...)
}

// newE2EWith is newE2E with the scan limits as tune leaves them.
func newE2EWith(t *testing.T, tune func(*config.Scan), kind string, projects ...config.ProjectScope) *e2e {
	t.Helper()
	bin := gittest.Bin(t)
	f, err := fakes.New(fakes.Options{Dir: t.TempDir(), GitBin: bin, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	bb := httptest.NewServer(f.Handler())
	t.Cleanup(bb.Close)

	// The app's own address is its public URL (the webhooks' base), known
	// only once the server listens: the handler is put in after.
	var handler http.Handler
	var handlerMu sync.Mutex
	appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerMu.Lock()
		h := handler
		handlerMu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(appSrv.Close)

	team := &config.Team{Slug: "e2e", Projects: projects, ExcludeRepos: config.DefaultExcludeRepos(),
		Forge:         config.Forge{Kind: kind, BaseURL: bb.URL, Token: fakes.BotToken, Username: fakes.BotUser},
		WebhookSecret: e2eSecret, Model: "mimo-v2.6-pro", APIKey: e2eKey, ReasoningEffort: "high",
		Language: config.DE, SecurityScan: true}
	cfg := &config.Config{Addr: "127.0.0.1:0", DataDir: t.TempDir(), PublicURL: appSrv.URL, AdminToken: adminToken,
		// Repos per day high enough that one day scans every seeded repo.
		Scan: config.Scan{DayStartHour: 2, MaxCallsPerDay: 10, MaxReposPerDay: 10,
			MaxChunksPerRepo: config.DefaultScanMaxChunks, ChunkTokens: config.DefaultChunkTokens,
			RescanAfterDays: config.DefaultRescanAfterDays, CloneMaxBytes: 1 << 20, MaxNanoUSDPerDay: 3_000_000_000},
		Teams: []*config.Team{team}}
	tune(&cfg.Scan)
	if cfg.Scan.CloneMaxBytes < fakes.SmallMax || cfg.Scan.CloneMaxBytes >= fakes.LargeBytes {
		t.Fatal("the clone cap must sit between the small seeds and the large one")
	}
	clock := &clockAt{t: time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)}
	logs := &logBuf{}
	lookup := func(name string) (string, bool) {
		v, ok := map[string]string{"LLMWIRE_LITELLM_BASE_URL": bb.URL + "/v1",
			"LLMWIRE_LITELLM_MODELS": "mimo-v2.6-pro"}[name]
		return v, ok
	}
	a, err := New(t.Context(), cfg, Options{Lookup: lookup, Now: clock.now, GitBin: bin,
		Log: slog.New(slog.NewTextHandler(logs, nil)),
		// RunDay is called directly: the team loop must never run.
		Sleep: func(context.Context, time.Duration) bool { t.Error("the team loop ran"); return false }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	handlerMu.Lock()
	handler = a.Handler
	handlerMu.Unlock()
	return &e2e{f: f, forge: bb, app: appSrv, a: a, served: a.Config.Teams[0], clock: clock, logs: logs}
}

// onboard is POST /onboard/e2e with the given token on the forge.
func (e *e2e) onboard(t *testing.T, body, token string) (int, string) {
	t.Helper()
	return post(t, e.app.URL+"/onboard/e2e", body, "Authorization", "Bearer "+e2eSecret, "X-Forge-Token", token)
}

// The whole story over the fakes, through the app main builds: onboard a
// claims-only team, scan a day, report the finding, mute it by reply, then a
// second day after the PR is declined and the head moved.
func TestEndToEnd(t *testing.T) {
	ctx := t.Context()
	e := newE2E(t, config.KindBitbucket)
	f, bb, a, served, clock, logs := e.f, e.forge, e.a, e.served, e.clock, e.logs

	// 1. Onboard: the admin claims SHOP for the team and grants the bot.
	status, body := e.onboard(t, `{"action":"grant-bot","projects":[{"key":"SHOP"}]}`, fakes.AdminToken)
	if status != http.StatusOK || !strings.Contains(body, `"healthy":true`) {
		t.Fatalf("onboard = %d %s", status, body)
	}

	// 2. Day one: shop-api has the flaw, shop-web nothing, shop-infra is
	// excluded, shop-media too large.
	day1 := "2026-12-14"
	if err := a.Runner.RunDay(ctx, served, day1); err != nil {
		t.Fatal(err)
	}
	api1 := lastScan(t, a, fakes.SeedVulnerable)
	if api1.Status != store.ScanCompleted || api1.ReportedAt == nil {
		t.Fatalf("shop-api day 1 = %+v, want completed and reported", api1)
	}
	if s := lastScan(t, a, fakes.SeedClean); s.Status != store.ScanCompleted {
		t.Errorf("shop-web = %s", s.Status)
	}
	if s := lastScan(t, a, fakes.SeedLarge); s.Status != store.ScanTooLarge {
		t.Errorf("shop-media = %s, want too_large", s.Status)
	}
	if n := scanCount(t, a, fakes.SeedInfra); n != 0 {
		t.Errorf("shop-infra scans = %d, want none", n)
	}
	crit, err := store.ScanFindings(ctx, a.DB, api1.ID, store.FindingCritical)
	if err != nil || len(crit) != 1 || crit[0].File != fakes.FlawFile || crit[0].Line != fakes.FlawLine {
		t.Fatalf("critical findings = %+v, %v", crit, err)
	}

	// The report PR: one comment per critical finding, in German.
	prs := f.PRs(fakes.SeedProject, fakes.SeedVulnerable)
	if len(prs) != 1 || prs[0].State != "OPEN" || !strings.HasPrefix(prs[0].Title, "Security-Scan-Befunde") {
		t.Fatalf("PRs = %+v", prs)
	}
	if len(prs[0].Comments) != len(crit) {
		t.Fatalf("comments = %d, want one per critical finding (%d)", len(prs[0].Comments), len(crit))
	}
	finding := prs[0].Comments[0]
	for _, want := range []string{"Kategorie", "Fehlalarm?", report.MutePhraseDE, fakes.FlawFile} {
		if !strings.Contains(finding.Text, want) {
			t.Errorf("finding comment lacks %q:\n%s", want, finding.Text)
		}
	}
	if finding.Author != fakes.BotUser {
		t.Errorf("finding comment by %s", finding.Author)
	}
	for _, slug := range []string{fakes.SeedClean, fakes.SeedLarge, fakes.SeedInfra} {
		if n := len(f.PRs(fakes.SeedProject, slug)); n != 0 {
			t.Errorf("%s has %d PRs", slug, n)
		}
	}

	// 3. Alice mutes it by reply: the fake delivers the signed webhook, the
	// app mutes and confirms once; the confirmation's own delivery is
	// ignored.
	alice, err := bitbucket.New("alice", config.Forge{BaseURL: bb.URL, Token: fakes.AliceToken, Username: fakes.AliceUser},
		slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	muteReply, err := alice.ReplyToComment(ctx, fakes.SeedProject, fakes.SeedVulnerable, prs[0].ID, finding.ID, report.MutePhraseDE)
	if err != nil {
		t.Fatal(err)
	}
	muted, err := store.ScanFindings(ctx, a.DB, api1.ID, store.FindingMuted)
	if err != nil || len(muted) != 1 || muted[0].ID != crit[0].ID {
		t.Errorf("muted = %+v, %v", muted, err)
	}
	// The bot's comments now: the finding and one confirmation, under the
	// mute reply.
	var confirmations []fakes.Comment
	for _, c := range f.PRs(fakes.SeedProject, fakes.SeedVulnerable)[0].Comments {
		if c.Author == fakes.BotUser && c.ID != finding.ID {
			confirmations = append(confirmations, c)
		}
	}
	if len(confirmations) != 1 || confirmations[0].Parent != muteReply {
		t.Errorf("confirmations = %+v, want one under reply %d", confirmations, muteReply)
	}

	// 4. The PR is declined (a live PR would hold the repo back), then the
	// head moves.
	decline := fmt.Sprintf("%s/rest/api/1.0/projects/%s/repos/%s/pull-requests/%d/decline", bb.URL,
		fakes.SeedProject, fakes.SeedVulnerable, prs[0].ID)
	if status, body := post(t, decline, "{}", "Authorization", "Bearer "+fakes.AliceToken); status != http.StatusOK {
		t.Fatalf("decline = %d %s", status, body)
	}
	wantPRState(t, a, prs[0].ID, store.PRDeclined)
	for _, d := range f.Deliveries() {
		if d.Status != http.StatusOK {
			t.Errorf("delivery %+v not accepted", d)
		}
	}
	head2, err := f.Commit(fakes.SeedProject, fakes.SeedVulnerable, "NOTES.md", []byte("release notes\n"))
	if err != nil {
		t.Fatal(err)
	}

	// 5. Day two: shop-api scanned at the new head, which changed no file to
	// read, so no call and no finding, and no new PR; shop-web unchanged and
	// skipped; shop-infra never.
	clock.set(time.Date(2026, 12, 15, 3, 0, 0, 0, time.UTC))
	if err := a.Runner.RunDay(ctx, served, "2026-12-15"); err != nil {
		t.Fatal(err)
	}
	api2 := lastScan(t, a, fakes.SeedVulnerable)
	if api2.ID == api1.ID || api2.CommitID != head2 || api2.Status != store.ScanCompleted {
		t.Fatalf("shop-api day 2 = %+v, want a new completed scan at %s", api2, head2)
	}
	if n, err := store.BudgetCallsUsed(ctx, a.DB, "e2e", "2026-12-15"); err != nil || n != 0 || api2.FilesTotal != 0 {
		t.Errorf("day 2 = %d calls, %v, scan %+v; want no call and no file to read", n, err, api2)
	}
	if fs, err := store.ScanFindings(ctx, a.DB, api1.ID); err != nil || len(fs) != 1 || fs[0].Status != store.FindingMuted ||
		fs[0].ResolvedAt != nil {
		t.Errorf("findings after day 2 = %+v, %v; want the one, still muted", fs, err)
	}
	if n := len(f.PRs(fakes.SeedProject, fakes.SeedVulnerable)); n != 1 {
		t.Errorf("PRs after day 2 = %d, want no new one", n)
	}
	if n := scanCount(t, a, fakes.SeedClean); n != 1 {
		t.Errorf("shop-web scans = %d, want 1: its head did not move", n)
	}
	if n := scanCount(t, a, fakes.SeedInfra); n != 0 {
		t.Errorf("shop-infra scans = %d", n)
	}
	if s := lastScan(t, a, fakes.SeedLarge); s.Status != store.ScanTooLarge {
		t.Errorf("shop-media after day 2 = %s, want too_large", s.Status)
	}

	// 6. The status page: the team, its repos and counters, none of the
	// finding texts or secrets.
	html := statusPage(t, a, "/?team=e2e")
	// Day one's budget: a profile and a scan call for each of the two
	// scanned repos; the judge is not counted.
	budget, err := store.BudgetCallsUsed(ctx, a.DB, "e2e", day1)
	if err != nil || budget != 4 {
		t.Errorf("day 1 budget = %d, %v; want 4", budget, err)
	}
	for _, want := range []string{"<h1>e2e</h1>", fakes.SeedVulnerable, fakes.SeedClean, fakes.SeedLarge,
		"Over the clone size limit",
		// shop-api's finding muted, none left critical.
		"No critical finding is open.",
		fmt.Sprintf(`<td class="num budget">%d <span class="of">of 10</span>`, budget)} {
		if !strings.Contains(html, want) {
			t.Errorf("status page lacks %q", want)
		}
	}
	if strings.Contains(html, "</b>critical") {
		t.Error("status page still counts a critical finding")
	}
	for _, leak := range []string{crit[0].Headline, crit[0].Explanation, crit[0].Attack, "SELECT id, name",
		e2eSecret, e2eKey, fakes.BotToken, fakes.AdminToken} {
		if strings.Contains(html, leak) {
			t.Errorf("status page carries %q", leak)
		}
	}
	for _, leak := range []string{e2eSecret, e2eKey, fakes.BotToken, fakes.AdminToken, fakes.AliceToken} {
		if strings.Contains(logs.String(), leak) {
			t.Errorf("log carries %q", leak)
		}
	}
}

// A finding's life over the fakes: reported on day one; its line changed, so
// day two's scan finds it fixed and reports nothing; the line back, so day
// three's scan opens it again and reports it in a new PR.
func TestFindingLifecycle(t *testing.T) {
	ctx := t.Context()
	e := newE2E(t, config.KindBitbucket)
	if status, body := e.onboard(t, `{"action":"grant-bot","projects":[{"key":"SHOP"}]}`, fakes.AdminToken); status != http.StatusOK {
		t.Fatalf("onboard = %d %s", status, body)
	}
	runDay := func(n int) *store.Scan {
		t.Helper()
		at := time.Date(2026, 12, 13+n, 3, 0, 0, 0, time.UTC)
		e.clock.set(at)
		if err := e.a.Runner.RunDay(ctx, e.served, at.Format(time.DateOnly)); err != nil {
			t.Fatal(err)
		}
		s := lastScan(t, e.a, fakes.SeedVulnerable)
		if s.Status != store.ScanCompleted || s.ReportedAt == nil {
			t.Fatalf("day %d's scan = %+v, want completed and reported\n%s", n, s, e.logs)
		}
		return s
	}
	commit := func(line string) string {
		t.Helper()
		head, err := e.f.Commit(fakes.SeedProject, fakes.SeedVulnerable, fakes.FlawFile,
			[]byte("package main\n\nfunc customers(name string) {\n"+line+"\n}\n"))
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	// finding is the one finding listed, whatever its state.
	finding := func() store.ListedFinding {
		t.Helper()
		got, err := store.ListFindings(ctx, e.a.DB, store.FindingFilter{Team: "e2e", Project: fakes.SeedProject,
			Repo: fakes.SeedVulnerable})
		if err != nil || len(got) != 1 {
			t.Fatalf("findings = %+v, %v; want the one", got, err)
		}
		return got[0]
	}

	runDay(1)
	first := finding()
	prs := e.f.PRs(fakes.SeedProject, fakes.SeedVulnerable)
	if len(prs) != 1 || len(prs[0].Comments) != 1 || first.State != store.StateOpen || first.Report == nil ||
		*first.Report.PR.PRID != prs[0].ID {
		t.Fatalf("day 1: finding %+v, PRs %+v; want it open and reported", first, prs)
	}
	decline := fmt.Sprintf("%s/rest/api/1.0/projects/%s/repos/%s/pull-requests/%d/decline", e.forge.URL,
		fakes.SeedProject, fakes.SeedVulnerable, prs[0].ID)
	if status, body := post(t, decline, "{}", "Authorization", "Bearer "+fakes.AliceToken); status != http.StatusOK {
		t.Fatalf("decline = %d %s", status, body)
	}
	wantPRState(t, e.a, prs[0].ID, store.PRDeclined)

	commit("\trows, err := db.Query(\"SELECT id, name FROM customers WHERE name = ?\", name)")
	second := runDay(2)
	if f := finding(); f.State != store.StateResolved || *f.Finding.ResolvedScanID != second.ID {
		t.Errorf("day 2: finding = %+v, want resolved by scan %d", f, second.ID)
	}
	if n := len(e.f.PRs(fakes.SeedProject, fakes.SeedVulnerable)); n != 1 {
		t.Errorf("PRs after day 2 = %d, want no new one", n)
	}

	head := commit(fakes.Flaw)
	third := runDay(3)
	f := finding()
	if f.Finding.ID != first.Finding.ID || f.State != store.StateOpen || f.Seen.ScanID != third.ID || f.Seen.Line != 4 {
		t.Errorf("day 3: finding = %+v, want %d open again, seen by scan %d", f, first.Finding.ID, third.ID)
	}
	prs = e.f.PRs(fakes.SeedProject, fakes.SeedVulnerable)
	if len(prs) != 2 || len(prs[1].Comments) != 1 || f.Report == nil || *f.Report.PR.PRID != prs[1].ID {
		t.Fatalf("day 3: PRs = %+v, report %+v; want it reported in a second PR", prs, f.Report)
	}
	if text := prs[1].Comments[0].Text; !strings.Contains(text, head) || !strings.Contains(text, "Zeile 4") {
		t.Errorf("day 3's comment = %s\nwant line 4 linked at %s", text, head)
	}
	// The status page lists it, linked to its line at the commit last scanned.
	if html := statusPage(t, e.a, "/findings?team=e2e"); !strings.Contains(html, fmt.Sprintf(`href="%s/projects/%s/repos/%s/browse/%s?at=%s#4"`,
		e.forge.URL, fakes.SeedProject, fakes.SeedVulnerable, fakes.FlawFile, head)) ||
		!strings.Contains(html, fmt.Sprintf(">PR #%d</a>", prs[1].ID)) {
		t.Errorf("the findings tab lacks the finding's links: %s", html)
	}
	for _, event := range []string{"finding_resolved", "finding_reopened"} {
		if n := strings.Count(e.logs.String(), "msg="+event); n != 1 {
			t.Errorf("%s logged %d times, want once", event, n)
		}
	}
}

// A fix that touches none of the quoted lines, over the fakes: a missing owner
// check is reported and its PR declined. While its file stays as it is, no scan
// reads it, so it stays open, and it is posted again. Once the
// check stands between the two quoted lines, the scan that does not find it
// again resolves it and posts nothing; the check gone, it is open and posted
// again.
func TestFixBetweenQuotedLines(t *testing.T) {
	ctx := t.Context()
	e := newE2E(t, config.KindBitbucket)
	const file = "invoice.go"
	const read, use = "\tid := r.URL.Query().Get(\"id\")\n", "\treturn repo.Find(id)\n"
	if fakes.FlawIDOR != read+use {
		t.Fatal("the fix does not go between the flaw's lines")
	}
	source := func(body string) []byte {
		return []byte("package main\n\nfunc invoice(r *http.Request) (Invoice, error) {\n" + body + "}\n")
	}
	commit := func(name string, body []byte) {
		t.Helper()
		if _, err := e.f.Commit(fakes.SeedProject, fakes.SeedVulnerable, name, body); err != nil {
			t.Fatal(err)
		}
	}
	// The seeded flaw out of the way: one finding in the repository.
	commit(fakes.FlawFile, []byte("package main\n"))
	commit(file, source(fakes.FlawIDOR))
	if status, body := e.onboard(t, `{"action":"grant-bot","projects":[{"key":"SHOP"}]}`, fakes.AdminToken); status != http.StatusOK {
		t.Fatalf("onboard = %d %s", status, body)
	}
	// runDay runs day n and returns the finding after it. wantPRs are the
	// repo's report PRs by then; a live one is declined.
	runDay := func(n, wantPRs int) store.ListedFinding {
		t.Helper()
		at := time.Date(2026, 12, 13+n, 3, 0, 0, 0, time.UTC)
		e.clock.set(at)
		if err := e.a.Runner.RunDay(ctx, e.served, at.Format(time.DateOnly)); err != nil {
			t.Fatal(err)
		}
		if s := lastScan(t, e.a, fakes.SeedVulnerable); s.Status != store.ScanCompleted || !s.StartedAt.Equal(at) {
			t.Fatalf("day %d's scan = %+v, want a new one, completed\n%s", n, s, e.logs)
		}
		got, err := store.ListFindings(ctx, e.a.DB, store.FindingFilter{Team: "e2e", Project: fakes.SeedProject,
			Repo: fakes.SeedVulnerable})
		if err != nil || len(got) != 1 || got[0].Finding.File != file {
			t.Fatalf("day %d: findings = %+v, %v; want the one", n, got, err)
		}
		prs := e.f.PRs(fakes.SeedProject, fakes.SeedVulnerable)
		if len(prs) != wantPRs {
			t.Fatalf("day %d: %d report PRs, want %d", n, len(prs), wantPRs)
		}
		if last := prs[len(prs)-1]; last.State == "OPEN" {
			if len(last.Comments) != 1 || !strings.Contains(last.Comments[0].Text, file) {
				t.Errorf("day %d: comments = %+v, want the finding", n, last.Comments)
			}
			decline := fmt.Sprintf("%s/rest/api/1.0/projects/%s/repos/%s/pull-requests/%d/decline", e.forge.URL,
				fakes.SeedProject, fakes.SeedVulnerable, last.ID)
			if status, body := post(t, decline, "{}", "Authorization", "Bearer "+fakes.AliceToken); status != http.StatusOK {
				t.Fatalf("decline = %d %s", status, body)
			}
		}
		return got[0]
	}

	first := runDay(1, 1)
	if first.State != store.StateOpen {
		t.Fatalf("day 1: finding = %+v, want open", first)
	}

	commit("NOTES.md", []byte("release notes\n"))
	e.f.SetBlind(true)
	if f := runDay(2, 2); f.State != store.StateOpen {
		t.Errorf("day 2: finding = %+v, want open: its file did not change", f)
	}
	e.f.SetBlind(false)

	commit(file, source(read+"\tif !owns(r, id) {\n\t\treturn Invoice{}, errForbidden\n\t}\n"+use))
	f := runDay(3, 2)
	if f.State != store.StateResolved || f.Finding.ResolvedReason == nil || *f.Finding.ResolvedReason != store.ResolvedNotFoundAgain {
		t.Errorf("day 3: finding = %+v, want resolved, not found again", f)
	}
	if html := statusPage(t, e.a, "/findings?team=e2e&state=resolved"); !strings.Contains(html, "Not found again") {
		t.Error("the findings tab does not say how it was resolved")
	}

	commit(file, source(fakes.FlawIDOR))
	f = runDay(4, 3)
	if f.State != store.StateOpen || f.Finding.ID != first.Finding.ID || f.Finding.ResolvedReason != nil {
		t.Errorf("day 4: finding = %+v, want %d open again", f, first.Finding.ID)
	}
}

// A repository read over the days: the first scan ends at the chunk limit, the
// next goes on with the rest at the same head, a commit brings the changed
// file, those that import it and those it imports, and a head nothing changed
// on is neither cloned nor asked about. The one finding, its PR declined each
// time, stays open, its file not read again, and is reported again only at
// another head.
func TestIncrementalScan(t *testing.T) {
	ctx := t.Context()
	e := newE2EWith(t, func(s *config.Scan) { s.MaxChunksPerRepo, s.ChunkTokens = 3, 220 }, config.KindBitbucket,
		config.ProjectScope{Key: fakes.SeedProject, Repos: []string{fakes.SeedClean}})
	if status, body := e.onboard(t, `{"action":"grant-bot"}`, fakes.AdminToken); status != http.StatusOK {
		t.Fatalf("onboard = %d %s", status, body)
	}
	commit := func(name, body string) {
		t.Helper()
		// Long enough that a chunk holds one of them.
		body += strings.Repeat("// a line of a comment that fills the file\n", 10)
		if _, err := e.f.Commit(fakes.SeedProject, fakes.SeedClean, name, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	const db = "exports.load = (id) => store.get(id);\n"
	commit("web/audit.js", "exports.rows = (day) => run(\"SELECT id FROM audit WHERE day = '\" + day);\n")
	commit("web/db.js", db)
	commit("web/orders.js", "const db = require('./db');\nexports.order = (id) => db.load(id);\n")
	commit("web/users.js", "const db = require('./db');\nexports.user = (id) => db.load(id);\n")
	commit("web/zip.js", "exports.zip = (s) => s;\n")

	// runDay runs day n and returns its scan calls, each the files it showed,
	// and its profile calls; a report PR left open is declined after.
	runDay := func(n int) (chunks [][]string, profiles int) {
		t.Helper()
		at := time.Date(2026, 12, 13+n, 3, 0, 0, 0, time.UTC)
		e.clock.set(at)
		before := len(e.f.Calls())
		if err := e.a.Runner.RunDay(ctx, e.served, at.Format(time.DateOnly)); err != nil {
			t.Fatal(err)
		}
		for _, c := range e.f.Calls()[before:] {
			switch c.Schema {
			case scan.SchemaName:
				chunks = append(chunks, c.Files)
			case scan.ProfileSchemaName:
				profiles++
			}
		}
		for _, pr := range e.f.PRs(fakes.SeedProject, fakes.SeedClean) {
			if pr.State == "OPEN" {
				decline := fmt.Sprintf("%s/rest/api/1.0/projects/%s/repos/%s/pull-requests/%d/decline", e.forge.URL,
					fakes.SeedProject, fakes.SeedClean, pr.ID)
				if status, body := post(t, decline, "{}", "Authorization", "Bearer "+fakes.AliceToken); status != http.StatusOK {
					t.Fatalf("decline = %d %s", status, body)
				}
			}
		}
		return chunks, profiles
	}
	fetches := func() (n int) {
		t.Helper()
		if err := e.a.DB.QueryRowContext(ctx, `SELECT count(*) FROM fetches`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	want := func(n int, end string, unchanged int, chunks [][]string, profiles int, wantChunks [][]string, wantProfiles int) {
		t.Helper()
		if !slices.EqualFunc(chunks, wantChunks, slices.Equal[[]string]) || profiles != wantProfiles {
			t.Errorf("day %d: chunks %q and %d profiles, want %q and %d", n, chunks, profiles, wantChunks, wantProfiles)
		}
		s := lastScan(t, e.a, fakes.SeedClean)
		var reason string
		if s.EndReason != nil {
			reason = *s.EndReason
		}
		if s.Status != store.ScanCompleted || reason != end || s.FilesUnchanged != unchanged {
			t.Errorf("day %d: scan = %+v, want completed %q with %d files unchanged", n, s, end, unchanged)
		}
	}
	// wantPRs checks the report PRs so far, each holding audit.js's finding and
	// declined at the end of its day, and that nothing is left to report.
	wantPRs := func(n, count int) {
		t.Helper()
		prs := e.f.PRs(fakes.SeedProject, fakes.SeedClean)
		if len(prs) != count || len(prs[count-1].Comments) != 1 {
			t.Errorf("day %d: PRs = %+v, want %d with one comment each", n, prs, count)
		}
		if s := lastScan(t, e.a, fakes.SeedClean); s.ReportedAt == nil {
			t.Errorf("day %d: scan = %+v, want it reported", n, s)
		}
	}

	chunks, profiles := runDay(1)
	want(1, store.EndChunkLimit, 0, chunks, profiles, [][]string{{"main.go", "go.mod"}, {"web/audit.js"}, {"web/db.js"}}, 1)
	wantPRs(1, 1)

	chunks, profiles = runDay(2)
	want(2, "", 4, chunks, profiles, [][]string{{"web/orders.js"}, {"web/users.js"}, {"web/zip.js"}}, 0)
	wantPRs(2, 1)

	commit("web/db.js", db+"exports.drop = (id) => store.del(id);\n")
	chunks, profiles = runDay(3)
	want(3, "", 4, chunks, profiles, [][]string{{"web/db.js"}, {"web/orders.js"}, {"web/users.js"}}, 0)
	wantPRs(3, 2)
	open, err := store.OpenFindings(ctx, e.a.DB, "e2e", fakes.SeedProject, fakes.SeedClean)
	if err != nil || len(open) != 1 || open[0].File != "web/audit.js" {
		t.Errorf("open findings after day 3 = %+v, %v; want audit.js's, its file read on day 1 alone", open, err)
	}

	commit("web/orders.js", "const db = require('./db');\nexports.order = (id) => db.drop(id);\n")
	chunks, profiles = runDay(4)
	want(4, "", 5, chunks, profiles, [][]string{{"web/db.js"}, {"web/orders.js"}}, 0)

	calls, clones, scans := len(e.f.Calls()), fetches(), scanCount(t, e.a, fakes.SeedClean)
	if clones != 4 || scans != 4 {
		t.Errorf("%d fetches and %d scans in four days, want one a day", clones, scans)
	}
	runDay(5)
	if len(e.f.Calls()) != calls || fetches() != clones || scanCount(t, e.a, fakes.SeedClean) != scans {
		t.Errorf("day 5 at an unchanged head: %d calls, %d fetches, want none more than %d and %d", len(e.f.Calls()),
			fetches(), calls, clones)
	}
	if !strings.Contains(e.logs.String(), "msg=repo_skipped") || !strings.Contains(e.logs.String(), "reason=unchanged") {
		t.Errorf("the skip is not logged:\n%s", e.logs)
	}
}

// The same story for a GitHub team, its repositories named in teams.yaml: the
// fake's GitHub API is the only one the app is given. Two findings, so that a
// mute has to hit its own; the one left is reported anew on day two, in a PR
// that is merged.
func TestEndToEndGitHub(t *testing.T) {
	ctx := t.Context()
	e := newE2E(t, config.KindGitHub, config.ProjectScope{Key: fakes.SeedProject,
		Repos: []string{fakes.SeedVulnerable, fakes.SeedClean}})
	const flaw2 = "package main\n\nfunc report(day string) {\n" +
		"\trows, err := db.Query(\"SELECT id FROM reports WHERE day = '\" + day + \"'\")\n}\n"
	if _, err := e.f.Commit(fakes.SeedProject, fakes.SeedVulnerable, "reports.go", []byte(flaw2)); err != nil {
		t.Fatal(err)
	}
	client := func(token string) *github.Client {
		t.Helper()
		c, err := github.New("e2e", config.Forge{Kind: config.KindGitHub, BaseURL: e.forge.URL, Token: token},
			slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	admin := client(fakes.AdminToken)
	// hooks are the webhooks on both repositories.
	hooks := func() (urls []string) {
		t.Helper()
		for _, repo := range []string{fakes.SeedVulnerable, fakes.SeedClean} {
			hs, err := admin.Hooks(ctx, fakes.SeedProject, repo)
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range hs {
				urls = append(urls, h.URL)
			}
		}
		return urls
	}
	pulls := e.forge.URL + "/api/v3/repos/" + fakes.SeedProject + "/" + fakes.SeedVulnerable + "/pulls/"

	// 1. Onboard. An owner without a repository is refused, and so is a
	// caller without admin rights; neither writes anything.
	if status, body := e.onboard(t, `{"action":"grant-bot","projects":[{"key":"SHOP"}]}`, fakes.AdminToken); status != http.StatusBadRequest {
		t.Errorf("onboard a whole owner = %d %s, want 400", status, body)
	}
	if status, body := e.onboard(t, `{"action":"grant-bot","projects":[{"key":"SHOP","repos":["shop-infra"]}]}`,
		fakes.AliceToken); status != http.StatusOK || !strings.Contains(body, "no project admin on SHOP/shop-infra") {
		t.Errorf("onboard without admin rights = %d %s", status, body)
	}
	if claims, err := store.NewClaims(e.a.DB).All(ctx); err != nil || len(claims) != 0 || len(hooks()) != 0 {
		t.Errorf("after the refusals: claims %v, %v, hooks %v", claims, err, hooks())
	}
	status, body := e.onboard(t, `{"action":"grant-bot"}`, fakes.AdminToken)
	if status != http.StatusOK || !strings.Contains(body, `"healthy":true`) ||
		strings.Count(body, "webhook created") < 2 || !strings.Contains(body, "maloney granted write") {
		t.Fatalf("onboard = %d %s", status, body)
	}
	hookURL := e.app.URL + "/webhooks/e2e"
	if got := hooks(); !slices.Equal(got, []string{hookURL, hookURL}) {
		t.Errorf("hooks = %v, want %s on each repository", got, hookURL)
	}
	for _, repo := range []string{fakes.SeedVulnerable, fakes.SeedClean} {
		if got, err := admin.Access(ctx, fakes.SeedProject, repo, fakes.BotUser); err != nil || !got.CanWrite {
			t.Errorf("the bot's access to %s = %+v, %v; want the invitation accepted", repo, got, err)
		}
	}
	if status, body := e.onboard(t, `{}`, fakes.AdminToken); status != http.StatusOK || !strings.Contains(body, `"healthy":true`) {
		t.Errorf("status = %d %s", status, body)
	}

	// 2. Day one: both named repositories, no other.
	if err := e.a.Runner.RunDay(ctx, e.served, "2026-12-14"); err != nil {
		t.Fatal(err)
	}
	api1 := lastScan(t, e.a, fakes.SeedVulnerable)
	if api1.Status != store.ScanCompleted || api1.ReportedAt == nil {
		t.Fatalf("shop-api day 1 = %+v, want completed and reported\n%s", api1, e.logs)
	}
	if s := lastScan(t, e.a, fakes.SeedClean); s.Status != store.ScanCompleted {
		t.Errorf("shop-web = %s", s.Status)
	}
	if n := scanCount(t, e.a, fakes.SeedInfra) + scanCount(t, e.a, fakes.SeedLarge); n != 0 {
		t.Errorf("scans of repositories not named = %d", n)
	}
	crit, err := store.ScanFindings(ctx, e.a.DB, api1.ID, store.FindingCritical)
	if err != nil || len(crit) != 2 {
		t.Fatalf("critical findings = %+v, %v; want 2", crit, err)
	}

	// The report PR: every finding a review comment of its own, a thread on
	// line 1 of the one marker file.
	prs := e.f.PRs(fakes.SeedProject, fakes.SeedVulnerable)
	if len(prs) != 1 || prs[0].State != "OPEN" || !strings.HasPrefix(prs[0].From, report.BranchPrefix) {
		t.Fatalf("PRs = %+v", prs)
	}
	pr := prs[0].ID
	if n := len(e.f.PRs(fakes.SeedProject, fakes.SeedClean)); n != 0 {
		t.Errorf("shop-web has %d PRs", n)
	}
	comments := reviewComments(t, pulls+strconv.Itoa(pr))
	if len(comments) != len(crit) {
		t.Fatalf("review comments = %+v, want one per finding", comments)
	}
	var muteID int
	for _, c := range comments {
		if c.User.Login != fakes.BotUser || c.InReplyTo != 0 || c.Line != 1 || c.Path != comments[0].Path ||
			!strings.HasPrefix(c.Path, forge.MarkerDir) || !strings.Contains(c.Body, report.MutePhraseDE) {
			t.Errorf("review comment = %+v", c)
		}
		if strings.Contains(c.Body, fakes.FlawFile) {
			muteID = c.ID
		}
	}
	if muteID == 0 {
		t.Fatalf("no comment names %s: %+v", fakes.FlawFile, comments)
	}
	if html := statusPage(t, e.a, "/?team=e2e"); !strings.Contains(html, fmt.Sprintf(`href="%s/SHOP/shop-api/pull/%d"`, e.forge.URL, pr)) {
		t.Error("status page lacks the link to the PR")
	}

	// 3. Alice mutes one by reply: that finding alone, one confirmation, in
	// the same thread.
	answer, err := client(fakes.AliceToken).ReplyToComment(ctx, fakes.SeedProject, fakes.SeedVulnerable, pr, muteID, report.MutePhraseDE)
	if err != nil {
		t.Fatal(err)
	}
	muted, err := store.ScanFindings(ctx, e.a.DB, api1.ID, store.FindingMuted)
	if err != nil || len(muted) != 1 || muted[0].File != fakes.FlawFile {
		t.Errorf("muted = %+v, %v; want the one in %s", muted, err, fakes.FlawFile)
	}
	var replies []reviewComment
	for _, c := range reviewComments(t, pulls+strconv.Itoa(pr)) {
		if c.InReplyTo != 0 && c.ID != answer {
			replies = append(replies, c)
		}
	}
	if len(replies) != 1 || replies[0].InReplyTo != muteID || replies[0].User.Login != fakes.BotUser {
		t.Errorf("confirmations = %+v, want one by the bot under comment %d", replies, muteID)
	}

	// 4. The PR is closed without a merge, then the head moves.
	if status, body := send(t, http.MethodPatch, pulls+strconv.Itoa(pr), `{"state":"closed"}`,
		"Authorization", "Bearer "+fakes.AliceToken); status != http.StatusOK {
		t.Fatalf("close = %d %s", status, body)
	}
	wantPRState(t, e.a, pr, store.PRDeclined)
	if _, err := e.f.Commit(fakes.SeedProject, fakes.SeedVulnerable, "NOTES.md", []byte("release notes\n")); err != nil {
		t.Fatal(err)
	}

	// 5. Day two: the muted finding stays muted, the other one is reported in
	// a new PR, which is merged.
	e.clock.set(time.Date(2026, 12, 15, 3, 0, 0, 0, time.UTC))
	if err := e.a.Runner.RunDay(ctx, e.served, "2026-12-15"); err != nil {
		t.Fatal(err)
	}
	prs = e.f.PRs(fakes.SeedProject, fakes.SeedVulnerable)
	if len(prs) != 2 || prs[1].State != "OPEN" {
		t.Fatalf("PRs after day 2 = %+v, want a second, open\n%s", prs, e.logs)
	}
	pr = prs[1].ID
	if cs := reviewComments(t, pulls+strconv.Itoa(pr)); len(cs) != 1 || !strings.Contains(cs[0].Body, "reports.go") {
		t.Errorf("second PR's comments = %+v, want the finding not muted", cs)
	}
	if status, body := send(t, http.MethodPut, pulls+strconv.Itoa(pr)+"/merge", `{}`,
		"Authorization", "Bearer "+fakes.AliceToken); status != http.StatusOK {
		t.Fatalf("merge = %d %s", status, body)
	}
	wantPRState(t, e.a, pr, store.PRMerged)

	// 6. Remove takes the webhooks away.
	if status, body := e.onboard(t, `{"action":"remove"}`, fakes.AdminToken); status != http.StatusOK ||
		strings.Count(body, "webhook removed") < 2 {
		t.Errorf("remove = %d %s", status, body)
	}
	if got := hooks(); len(got) != 0 {
		t.Errorf("hooks after remove = %v", got)
	}

	for _, d := range e.f.Deliveries() {
		if d.Status != http.StatusOK {
			t.Errorf("delivery %+v not accepted", d)
		}
	}
	basic := base64.StdEncoding.EncodeToString([]byte(fakes.BotUser + ":" + fakes.BotToken))
	for _, leak := range []string{e2eSecret, e2eKey, fakes.BotToken, fakes.AdminToken, fakes.AliceToken, basic} {
		if strings.Contains(e.logs.String(), leak) {
			t.Errorf("log carries %q", leak)
		}
	}
}

// reviewComment is a review comment as GitHub's API lists it.
type reviewComment struct {
	ID        int    `json:"id"`
	InReplyTo int    `json:"in_reply_to_id"`
	Path      string `json:"path"`
	Line      int    `json:"line"`
	Body      string `json:"body"`
	User      struct {
		Login string `json:"login"`
	} `json:"user"`
}

func reviewComments(t *testing.T, pull string) []reviewComment {
	t.Helper()
	status, body := send(t, http.MethodGet, pull+"/comments", "", "Authorization", "Bearer "+fakes.AliceToken)
	var out []reviewComment
	if err := json.Unmarshal([]byte(body), &out); err != nil || status != http.StatusOK {
		t.Fatalf("comments = %d %s, %v", status, body, err)
	}
	return out
}

func wantPRState(t *testing.T, a *App, id int, want string) {
	t.Helper()
	pr, err := store.PRByForgeID(t.Context(), a.DB, "e2e", fakes.SeedProject, fakes.SeedVulnerable, id)
	if err != nil || pr == nil || pr.State != want {
		t.Fatalf("PR row = %+v, %v; want %s", pr, err, want)
	}
}

// statusPage is the status page's tab at path as a logged-in user gets it.
func statusPage(t *testing.T, a *App, path string) string {
	t.Helper()
	w := callWith(a.Handler, http.MethodGet, path, tokenLogin(t, a.Handler))
	if w.Code != http.StatusOK {
		t.Fatalf("status page %s = %d", path, w.Code)
	}
	return w.Body.String()
}

// post is send with POST.
func post(t *testing.T, url, body string, headers ...string) (int, string) {
	t.Helper()
	return send(t, http.MethodPost, url, body, headers...)
}

// send sends a JSON body with headers (name, value pairs).
func send(t *testing.T, method, url, body string, headers ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func lastScan(t *testing.T, a *App, repo string) *store.Scan {
	t.Helper()
	s, err := store.LastScan(t.Context(), a.DB, "e2e", fakes.SeedProject, repo)
	if err != nil || s == nil {
		t.Fatalf("last scan of %s = %v, %v", repo, s, err)
	}
	return s
}

func scanCount(t *testing.T, a *App, repo string) int {
	t.Helper()
	var n int
	if err := a.DB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM scans WHERE team_slug = ? AND project_key = ? AND repo_slug = ?`,
		"e2e", fakes.SeedProject, repo).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
