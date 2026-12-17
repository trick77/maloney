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
	"github.com/trick77/maloney/internal/store"
)

// TestPreview serves the page on a seeded database at STATUS_PREVIEW_ADDR
// until interrupted, to look at it in a browser:
//
//	STATUS_PREVIEW_ADDR=127.0.0.1:18099 go test ./internal/status -run TestPreview -v -timeout 0
func TestPreview(t *testing.T) {
	addr := os.Getenv("STATUS_PREVIEW_ADDR")
	if addr == "" {
		t.Skip("STATUS_PREVIEW_ADDR not set")
	}
	now := time.Now().Truncate(time.Minute)
	d := Deps{DB: openDB(t), Version: "0.4.1", Now: time.Now,
		Scan: config.Scan{DayStartHour: 2, DayStartMinute: 0, MaxCallsPerDay: 3, MaxReposPerDay: 1,
			MaxNanoUSDPerDay: 3_000_000_000},
		Teams: []*config.Team{
			{Slug: "payments", Model: "gpt-5.5", Language: config.EN, SecurityScan: true,
				Bitbucket: config.Bitbucket{BaseURL: "https://bitbucket.example.com"}},
			{Slug: "search", Model: "claude-sonnet", Language: config.DE,
				Bitbucket: config.Bitbucket{BaseURL: "https://bitbucket.example.com"}},
		},
		Disabled: map[string]string{
			"platform": "bitbucket.token_env: environment variable PLATFORM_BITBUCKET_TOKEN is not set; " +
				"projects.0.repos: Value error, repos must list at least one slug when present",
		},
	}
	seedPreview(t, d, now)

	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t.Logf("serving http://%s/ until interrupted", addr)
	if err := httpx.Serve(ctx, httpx.NewServer(addr, Routes(d)), 5*time.Second); err != nil &&
		!errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
}

// seedPreview is a week of scan days and repos in every state for payments.
func seedPreview(t *testing.T, d Deps, now time.Time) {
	s := seeder{t: t, db: d.DB}
	const team = "payments"
	dayStart := func(back int) time.Time {
		y, m, dd := now.AddDate(0, 0, -back).Date()
		return time.Date(y, m, dd, 2, 0, 0, 0, time.Local)
	}
	label := func(back int) string { return dayStart(back).Format(time.DateOnly) }
	outcomes := []string{"", store.DayBudgetSpent, store.DayRepoLimit, store.DayNothingToScan, store.DayBudgetSpent,
		store.DayFailed, store.DayBudgetSpent, store.DayCostLimit}
	for back, o := range outcomes {
		s.day(team, label(back), dayStart(back), o, dayStart(back).Add(95*time.Minute))
		if o == store.DayCostLimit {
			s.call(team, label(back), store.CallProfile, nano(0.42))
			s.call(team, label(back), store.CallScan, nano(2.71))
			s.call(team, label(back), store.CallJudge, nano(0.38))
		}
		if o == store.DayBudgetSpent {
			s.call(team, label(back), store.CallProfile, nano(0.21))
			s.call(team, label(back), store.CallScan, nano(1.84))
			s.call(team, label(back), store.CallScan, nano(2.07))
			s.call(team, label(back), store.CallJudge, nano(0.33))
			if back == 4 {
				s.call(team, label(back), store.CallJudge, nil)
			}
		}
	}

	api := s.ended(team, "PAY", "payment-api", "9f3c2a17b4e85d60", store.ScanCompleted, "", dayStart(3), dayStart(1).Add(80*time.Minute))
	s.findings(api, team, "PAY", "payment-api", store.FindingCritical, 2)
	s.findings(api, team, "PAY", "payment-api", store.FindingNotCritical, 5)
	s.findings(api, team, "PAY", "payment-api", store.FindingMuted, 1)
	s.findings(api, team, "PAY", "payment-api", store.FindingDroppedValidation, 3)
	s.findings(api, team, "PAY", "payment-api", store.FindingRepeat, 2)
	s.pr(team, "PAY", "payment-api", 1287, dayStart(1).Add(82*time.Minute))

	gw := s.ended(team, "PAY", "card-gateway", "51ab0c9e2d7f4410", store.ScanCompleted, "", dayStart(6), dayStart(5).Add(40*time.Minute))
	s.findings(gw, team, "PAY", "card-gateway", store.FindingJudgedDropped, 4)
	s.findings(gw, team, "PAY", "card-gateway", store.FindingNotCritical, 1)

	s.ended(team, "PAY", "ledger", "c0ffee1234567890", store.ScanAbandoned, store.EndTooManyFailures, dayStart(5), dayStart(5).Add(30*time.Minute))
	s.ended(team, "PAY", "refunds", "aa11bb22cc33dd44", store.ScanCompleted, "", dayStart(4), dayStart(4).Add(50*time.Minute))
	s.pr(team, "PAY", "refunds", 0, dayStart(4).Add(51*time.Minute))
	cut := s.ended(team, "PAY", "fraud-rules", "3d2c1b0a99887766", store.ScanCompleted, store.EndChunkLimit, dayStart(3),
		dayStart(2).Add(70*time.Minute))
	_, err := d.DB.ExecContext(t.Context(), `UPDATE scans SET files_scanned = 12, files_skipped = 2 WHERE id = ?`, cut)
	s.must(err)
	s.findings(cut, team, "PAY", "fraud-rules", store.FindingNotCritical, 2)
	s.tooLarge(team, "DATA", "warehouse-monorepo", dayStart(2).Add(5*time.Minute))
	web := s.running(team, "PAY", "checkout-web", "e7d6c5b4a3928170", 214, 61, 9, dayStart(0), now.Add(-12*time.Minute))
	s.findings(web, team, "PAY", "checkout-web", store.FindingUnjudged, 3)
	s.findings(web, team, "PAY", "checkout-web", store.FindingCritical, 1)
}
