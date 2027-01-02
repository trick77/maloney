package status

import (
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/store"
)

// TestPreview serves the page on a seeded database at STATUS_PREVIEW_ADDR
// until interrupted, to look at it in a browser; /login is the login page:
//
//	STATUS_PREVIEW_ADDR=127.0.0.1:18099 go test ./internal/status -run TestPreview -v -timeout 0
func TestPreview(t *testing.T) {
	addr := os.Getenv("STATUS_PREVIEW_ADDR")
	if addr == "" {
		t.Skip("STATUS_PREVIEW_ADDR not set")
	}
	now := time.Now().Truncate(time.Minute)
	d := Deps{DB: openDB(t), Version: "0.4.1", Now: time.Now,
		User: func(*http.Request) string { return "jane@example.com" }, LogoutPath: "/logout",
		Scan: config.Scan{DayStartHour: 2, DayStartMinute: 0, MaxCallsPerDay: 3, MaxReposPerDay: 1,
			MaxNanoUSDPerDay: 3_000_000_000},
		Teams: []*config.Team{
			{Slug: "payments", Model: "gpt-5.5", Language: config.EN, SecurityScan: true,
				Forge: config.Forge{BaseURL: "https://bitbucket.example.com"}},
			{Slug: "search", Model: "mimo-v2.6-pro", Language: config.DE, SecurityScan: true,
				Forge: config.Forge{BaseURL: "https://bitbucket.example.com"}},
			{Slug: "mobile", Model: "gpt-5.5", Language: config.EN, Forge: config.Forge{BaseURL: "https://bitbucket.example.com"}},
		},
		Repos: func(team string) []store.RepoRef {
			switch team {
			case "payments":
				refs := []store.RepoRef{{Project: "DATA", Repo: "warehouse-monorepo"}, {Project: "DATA", Repo: "runbooks"}}
				for _, repo := range previewRepos {
					refs = append(refs, store.RepoRef{Project: "PAY", Repo: repo})
				}
				return refs
			case "search":
				return []store.RepoRef{{Project: "SRCH", Repo: "indexer"}, {Project: "SRCH", Repo: "query-api"},
					{Project: "SRCH", Repo: "synonyms"}}
			}
			return nil
		},
		Disabled: map[string]string{
			"platform": "bitbucket.token_env: environment variable PLATFORM_BITBUCKET_TOKEN is not set; " +
				"projects.0.repos: Value error, repos must list at least one slug when present",
		},
	}
	seedPreview(t, d, now)
	runs := t.TempDir()
	d.Evals = evals.NewDir(runs)
	instanceRun(t, runs, "2027-01-02", nil)
	instanceRun(t, runs, "2027-01-03", func(r *evals.Report) { r.Prompts = "0123456789" })
	mux := http.NewServeMux()
	mux.Handle("/", Routes(d))
	mux.Handle("/login", Login(LoginPage{Status: http.StatusOK, TokenPath: "/login", OIDCPath: "/auth/login"}))

	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t.Logf("serving http://%s/ until interrupted", addr)
	if err := httpx.Serve(ctx, httpx.NewServer(addr, mux), 5*time.Second); err != nil &&
		!errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
}

// previewRepos are the repos of payments' project PAY.
var previewRepos = []string{"payment-api", "card-gateway", "checkout-web", "fraud-rules", "refunds", "ledger"}

// seedPreview is a full period and repos in every state over two projects for
// payments, three thin days in one project for search, nothing for mobile,
// whose scanning is off.
func seedPreview(t *testing.T, d Deps, now time.Time) {
	s := seeder{t: t, db: d.DB}
	const team = "payments"
	dayStart := func(back int) time.Time {
		y, m, dd := now.AddDate(0, 0, -back).Date()
		return time.Date(y, m, dd, 2, 0, 0, 0, time.Local)
	}
	label := func(back int) string { return dayStart(back).Format(time.DateOnly) }
	outcomes := []string{"", store.DayBudgetSpent, store.DayRepoLimit, store.DayNothingToScan, store.DayBudgetSpent,
		store.DayModelFailed, store.DayBudgetSpent, store.DayCostLimit, store.DayInterrupted, store.DayFailed, store.DayForgeFailed}
	repos := previewRepos
	spend := func(back int, kind string, round int, cost *int64) {
		c := callSpec{team: team, project: "PAY", repo: repos[back%len(repos)], day: label(back), kind: kind, round: round,
			profile: "gpt-5.5", nano: cost, tokens: [5]int64{210_000, 520_000, 60_000, 41_000, 17_000},
			took: time.Duration(9+back*7%60) * time.Second}
		if back > 18 {
			c.profile = "house-model-3"
		}
		s.callAt(dayStart(back).Add(time.Hour), c)
	}
	for back, o := range outcomes {
		s.day(team, label(back), dayStart(back), o, dayStart(back).Add(95*time.Minute))
		if o == store.DayCostLimit {
			spend(back, store.CallProfile, 0, nano(0.42))
			spend(back, store.CallScan, 0, nano(2.71))
			spend(back, store.CallJudge, 1, nano(0.38))
		}
		if o == store.DayBudgetSpent {
			spend(back, store.CallProfile, 0, nano(0.21))
			spend(back, store.CallScan, 0, nano(1.04))
			spend(back, store.CallScan, 0, nano(1.07))
			spend(back, store.CallJudge, 1, nano(0.33))
			spend(back, store.CallFix, 0, nano(0.12))
			if back == 4 {
				spend(back, store.CallJudge, 2, nil)
			}
		}
	}
	for back := len(outcomes); back < PeriodDays; back++ {
		if back == 15 || back == 16 {
			continue
		}
		s.day(team, label(back), dayStart(back), store.DayBudgetSpent, dayStart(back).Add(95*time.Minute))
		spend(back, store.CallScan, 0, nano(0.9+float64(back*7%11)/10))
		spend(back, store.CallJudge, 1, nano(0.2+float64(back%4)/10))
		if back%3 == 0 {
			spend(back, store.CallFix, 0, nano(0.09))
		}
	}
	for i, o := range []llm.Outcome{llm.OutcomeTimedOut, llm.OutcomeTimedOut, llm.OutcomeTimedOut, llm.OutcomeUnparseable,
		llm.OutcomeUnparseable, llm.OutcomeRateLimited} {
		s.callAt(dayStart(i+8), callSpec{team: team, project: "PAY", repo: "ledger", day: label(i + 8), kind: store.CallScan, outcome: o,
			took: 3 * time.Minute})
	}
	for i := range 34 {
		mb := int64(12+i*9) << 20
		s.fetch(team, repos[i%len(repos)], store.FetchOK, time.Duration(1200+i*i*35)*time.Millisecond, &mb, dayStart(i%PeriodDays))
	}
	s.fetch(team, "warehouse-monorepo", store.FetchTooLarge, 192*time.Second, nil, dayStart(2))
	s.fetch(team, "ledger", store.FetchFailed, 30*time.Second, nil, dayStart(5))
	for i := range 3 {
		s.forgeError(team, dayStart(i*4))
	}
	for i, c := range []string{"hardcoded_secret", "injection", "auth_bypass", "ssrf", "unsafe_deserialization", "xss", "path_traversal"} {
		s.reported(team, "PAY", "card-gateway", c, store.FindingCritical, 8-i, dayStart(9), dayStart(8))
	}
	s.reported(team, "PAY", "card-gateway", "xss", store.FindingMuted, 4, dayStart(9), dayStart(8))
	s.reported(team, "PAY", "card-gateway", "xss", store.FindingRepeat, 61, dayStart(9), time.Time{})
	s.reported(team, "PAY", "card-gateway", "xss", store.FindingDroppedValidation, 44, dayStart(9), time.Time{})
	s.prRun(team, "PAY", "card-gateway", 1201, dayStart(20), prStep{store.PRDeclined, dayStart(18)}, prStep{store.PROpen, dayStart(17)},
		prStep{store.PRMerged, dayStart(12)})
	s.prRun(team, "PAY", "card-gateway", 1230, dayStart(11), prStep{store.PRMerged, dayStart(9)})
	s.prRun(team, "PAY", "card-gateway", 1244, dayStart(8), prStep{store.PRMerged, dayStart(7)})
	s.prRun(team, "PAY", "ledger", 1250, dayStart(7), prStep{store.PRDeclined, dayStart(6)})
	s.prRun(team, "PAY", "ledger", 1255, dayStart(5))
	for i, repo := range repos {
		s.completed(team, "PAY", repo, "", 180+i*40, 20+i*3, dayStart(22-i))
		s.completed(team, "PAY", repo, "", 180+i*40, 20+i*3, dayStart(14-i))
	}
	s.completed(team, "DATA", "warehouse-monorepo", "", 2400, 310, dayStart(13))
	seedThin(s, dayStart)

	api := s.ended(team, "PAY", "payment-api", "9f3c2a17b4e85d60", store.ScanCompleted, "", dayStart(3), dayStart(1).Add(80*time.Minute))
	s.findings(api, team, "PAY", "payment-api", store.FindingCritical, 2)
	s.findings(api, team, "PAY", "payment-api", store.FindingNotCritical, 5)
	s.findings(api, team, "PAY", "payment-api", store.FindingMuted, 1)
	s.findings(api, team, "PAY", "payment-api", store.FindingDroppedValidation, 3)
	s.findings(api, team, "PAY", "payment-api", store.FindingRepeat, 2)
	s.fixStates(api, team, "PAY", "payment-api", dayStart(1).Add(81*time.Minute))
	s.pr(team, "PAY", "payment-api", 1287, dayStart(1).Add(82*time.Minute))
	_, err := d.DB.ExecContext(t.Context(), `UPDATE findings SET scan_pr_id = (SELECT id FROM prs WHERE pr_id = 1287),
		comment_id = id, reported_at = created_at WHERE scan_id = ? AND status = ?`, api, store.FindingCritical)
	s.must(err)

	for i, m := range []struct{ headline, kind, reason string }{
		{"Role check missing in the refund handler", store.MuteFalsePositive, "the proxy checks the role"},
		{"Weak cipher for the link token", store.MuteAcceptedRisk, "a stronger one makes the URL too long, the token is not sensitive"},
	} {
		critical := "critical"
		at := dayStart(1).Add(83 * time.Minute)
		ids, err := store.InsertFindings(t.Context(), d.DB, []store.Finding{{ScanID: api, TeamSlug: team, Project: "PAY",
			Repo: "payment-api", Day: at.Format(time.DateOnly), File: "internal/link/token.go", Line: 20 + i, EndLine: 20 + i,
			Category: "crypto_misuse", Headline: m.headline, Explanation: markExplain, Attack: markAttack,
			Evidence: []string{m.headline}, EvidenceHashes: []string{m.headline}, Fingerprint: "fp",
			Status: store.FindingCritical, JudgeReason: &critical, ReportedAt: &at}})
		s.must(err)
		_, _, err = store.InsertMute(t.Context(), d.DB, ids[0], 1287, int64(900+i), "alice", m.kind, m.reason, at)
		s.must(err)
	}

	gw := s.ended(team, "PAY", "card-gateway", "51ab0c9e2d7f4410", store.ScanCompleted, "", dayStart(6), dayStart(5).Add(40*time.Minute))
	s.findings(gw, team, "PAY", "card-gateway", store.FindingJudgedDropped, 4)
	s.findings(gw, team, "PAY", "card-gateway", store.FindingNotCritical, 1)

	s.ended(team, "PAY", "ledger", "c0ffee1234567890", store.ScanAbandoned, store.EndTooManyFailures, dayStart(5), dayStart(5).Add(30*time.Minute))
	// Deleted on the forge, so not in the team's list: its rows show, in no
	// figure.
	legacy := s.ended(team, "PAY", "legacy-billing", "77aa66bb55cc44dd", store.ScanAbandoned, store.EndRepoGone, dayStart(9), dayStart(8))
	s.findings(legacy, team, "PAY", "legacy-billing", store.FindingCritical, 3)
	s.ended(team, "PAY", "refunds", "aa11bb22cc33dd44", store.ScanCompleted, "", dayStart(4), dayStart(4).Add(50*time.Minute))
	s.pr(team, "PAY", "refunds", 0, dayStart(4).Add(51*time.Minute))
	cut := s.ended(team, "PAY", "fraud-rules", "3d2c1b0a99887766", store.ScanCompleted, store.EndChunkLimit, dayStart(3),
		dayStart(2).Add(70*time.Minute))
	_, err = d.DB.ExecContext(t.Context(), `UPDATE scans SET files_scanned = 12, files_skipped = 2, team_notes = 1 WHERE id = ?`, cut)
	s.must(err)
	s.findings(cut, team, "PAY", "fraud-rules", store.FindingNotCritical, 2)
	s.tooLarge(team, "DATA", "warehouse-monorepo", dayStart(2).Add(5*time.Minute))
	web := s.running(team, "PAY", "checkout-web", "e7d6c5b4a3928170", 214, 61, 9, dayStart(0), now.Add(-12*time.Minute))
	_, err = d.DB.ExecContext(t.Context(), `UPDATE scans SET files_client_unread = 1342 WHERE id = ?`, web)
	s.must(err)
	s.findings(web, team, "PAY", "checkout-web", store.FindingUnjudged, 3)
	s.findings(web, team, "PAY", "checkout-web", store.FindingCritical, 1)
	// Judge calls: the days' budgets are spent already.
	lastScan := func(repo string, id int64, back int, cost *int64) {
		s.callAt(dayStart(back), callSpec{team: team, project: "PAY", repo: repo, day: label(back), scan: id, kind: store.CallJudge, round: 1,
			profile: "gpt-5.5", nano: cost, tokens: [5]int64{12_000, 8_000, 0, 2_000, 0}, took: 14 * time.Second})
	}
	lastScan("payment-api", api, 1, nano(0.08))
	lastScan("card-gateway", gw, 5, nano(0.12))
	lastScan("card-gateway", gw, 5, nil)
	lastScan("fraud-rules", cut, 2, nano(0.02))
	lastScan("checkout-web", web, 0, nano(0.06))
	// Its only call has no price: a dash beside the note.
	s.callAt(dayStart(2), callSpec{team: team, project: "DATA", repo: "warehouse-monorepo", day: label(2), kind: store.CallProfile,
		profile: "gpt-5.5", tokens: [5]int64{9_000, 0, 0, 1_000, 0}, took: 8 * time.Second})
}

// seedThin is search, onboarded three days ago: every threshold unmet, and
// yesterday's run still going, past the start of today's.
func seedThin(s seeder, dayStart func(back int) time.Time) {
	const team = "search"
	for back := 3; back >= 1; back-- {
		at := dayStart(back)
		day, outcome := at.Format(time.DateOnly), store.DayBudgetSpent
		if back == 1 {
			outcome = ""
		}
		s.day(team, day, at, outcome, at.Add(time.Hour))
		for i, kind := range []string{store.CallProfile, store.CallScan, store.CallScan, store.CallJudge} {
			if back == 1 && i > 0 {
				continue // still at it
			}
			c := callSpec{team: team, project: "SRCH", repo: "indexer", day: day, kind: kind, profile: "mimo-v2.6-pro",
				nano: nano(0.03 * float64(i+1)), tokens: [5]int64{90_000, 30_000, 0, 9_000, 2_000}, took: time.Duration(5+i) * time.Second}
			if kind == store.CallJudge {
				c.round = 1
			}
			s.callAt(at.Add(time.Hour), c)
		}
	}
	clone := int64(188) << 20
	s.fetch(team, "indexer", store.FetchOK, 9*time.Second, &clone, dayStart(3))
	s.completed(team, "SRCH", "indexer", "", 140, 12, dayStart(2).Add(time.Hour))
	s.running(team, "SRCH", "query-api", "4be1d0c2a7f39e55", 1210, 540, 12, dayStart(1).Add(time.Hour), dayStart(0).Add(time.Hour))
	s.reported(team, "SRCH", "indexer", "ssrf", store.FindingCritical, 2, dayStart(1), dayStart(1))
	s.reported(team, "SRCH", "indexer", "xss", store.FindingJudgedDropped, 5, dayStart(1), time.Time{})
	s.prRun(team, "SRCH", "indexer", 12, dayStart(1).Add(2*time.Hour))
}
