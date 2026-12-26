package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/report"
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

// The whole story over the fakes, through the app main builds: onboard a
// claims-only team, scan a day, report the finding, mute it by reply, then a
// second day after the PR is declined and the head moved.
func TestEndToEnd(t *testing.T) {
	ctx := t.Context()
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

	team := &config.Team{Slug: "e2e", ExcludeRepos: config.DefaultExcludeRepos(),
		Forge:         config.Forge{Kind: config.KindBitbucket, BaseURL: bb.URL, Token: fakes.BotToken, Username: fakes.BotUser},
		WebhookSecret: e2eSecret, Model: "mimo-v2.6-pro", APIKey: e2eKey, ReasoningEffort: "high",
		Language: config.DE, SecurityScan: true}
	cfg := &config.Config{Addr: "127.0.0.1:0", DataDir: t.TempDir(), PublicURL: appSrv.URL,
		// Repos per day high enough that one day scans every seeded repo.
		Scan: config.Scan{DayStartHour: 2, MaxCallsPerDay: 10, MaxReposPerDay: 10,
			MaxChunksPerRepo: config.DefaultScanMaxChunks, ChunkTokens: config.DefaultChunkTokens,
			CloneMaxBytes: 1 << 20, MaxNanoUSDPerDay: 3_000_000_000},
		Teams: []*config.Team{team}}
	if cfg.Scan.CloneMaxBytes < fakes.SmallMax || cfg.Scan.CloneMaxBytes >= fakes.LargeBytes {
		t.Fatal("the clone cap must sit between the small seeds and the large one")
	}
	clock := &clockAt{t: time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)}
	var logs logBuf
	lookup := func(name string) (string, bool) {
		v, ok := map[string]string{"LLMWIRE_LITELLM_BASE_URL": bb.URL + "/v1",
			"LLMWIRE_LITELLM_MODELS": "mimo-v2.6-pro"}[name]
		return v, ok
	}
	a, err := New(ctx, cfg, Options{Lookup: lookup, Now: clock.now, GitBin: bin,
		Log: slog.New(slog.NewTextHandler(&logs, nil)),
		// RunDay is called directly: the team loop must never run.
		Sleep: func(context.Context, time.Duration) bool { t.Error("the team loop ran"); return false }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	handlerMu.Lock()
	handler = a.Handler
	handlerMu.Unlock()
	served := a.Config.Teams[0]

	// 1. Onboard: the admin claims SHOP for the team and grants the bot.
	status, body := post(t, appSrv.URL+"/onboard/e2e", `{"action":"grant-bot","projects":[{"key":"SHOP"}]}`,
		"Authorization", "Bearer "+e2eSecret, "X-Bitbucket-Token", fakes.AdminToken)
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
	pr, err := store.PRByForgeID(ctx, a.DB, "e2e", fakes.SeedProject, fakes.SeedVulnerable, prs[0].ID)
	if err != nil || pr == nil || pr.State != store.PRDeclined {
		t.Fatalf("PR row = %+v, %v; want declined", pr, err)
	}
	for _, d := range f.Deliveries() {
		if d.Status != http.StatusOK {
			t.Errorf("delivery %+v not accepted", d)
		}
	}
	head2, err := f.Commit(fakes.SeedProject, fakes.SeedVulnerable, "NOTES.md", []byte("release notes\n"))
	if err != nil {
		t.Fatal(err)
	}

	// 5. Day two: shop-api scanned anew at the new head, the finding stored
	// muted, no new PR; shop-web unchanged and skipped; shop-infra never.
	clock.set(time.Date(2026, 12, 15, 3, 0, 0, 0, time.UTC))
	if err := a.Runner.RunDay(ctx, served, "2026-12-15"); err != nil {
		t.Fatal(err)
	}
	api2 := lastScan(t, a, fakes.SeedVulnerable)
	if api2.ID == api1.ID || api2.CommitID != head2 || api2.Status != store.ScanCompleted {
		t.Fatalf("shop-api day 2 = %+v, want a new completed scan at %s", api2, head2)
	}
	if fs, err := store.ScanFindings(ctx, a.DB, api2.ID); err != nil || len(fs) != 1 || fs[0].Status != store.FindingMuted {
		t.Errorf("day 2 findings = %+v, %v; want the one, muted", fs, err)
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
	resp, err := http.Get(appSrv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	html := string(page)
	// Day one's budget: a profile and a scan call for each of the two
	// scanned repos; the judge is not counted.
	budget, err := store.BudgetCallsUsed(ctx, a.DB, "e2e", day1)
	if err != nil || budget != 4 {
		t.Errorf("day 1 budget = %d, %v; want 4", budget, err)
	}
	for _, want := range []string{"<h2>e2e</h2>", fakes.SeedVulnerable, fakes.SeedClean, fakes.SeedLarge,
		"over the clone size limit",
		// Both of shop-api's findings (day one's, day two's) muted, none
		// left critical.
		"<b>2</b>muted",
		fmt.Sprintf(`<td class="num">%d<span class="of"> / 10</span>`, budget)} {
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

// post sends a JSON body with headers (name, value pairs).
func post(t *testing.T, url, body string, headers ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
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
