package status

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/store"
)

// Marker strings seeded into everything the page must never show: finding
// texts, a file path, the repository profile, a team's secrets.
const (
	markHeadline = "LEAKHEADLINE"
	markExplain  = "LEAKEXPLAIN"
	markAttack   = "LEAKATTACK"
	markEvidence = "LEAKEVIDENCE"
	markFile     = "src/LEAKPATH.go"
	markCategory = "LEAKCATEGORY"
	markJudge    = "LEAKJUDGE"
	markProof    = "LEAKPROOF"
	markRelated  = "LEAKRELATED"
	markProfile  = "LEAKPROFILE"
	markToken    = "LEAKTOKEN"
	markWebhook  = "LEAKWEBHOOK"
	markAPIKey   = "LEAKAPIKEY"
)

// openDB opens a real SQLite file in t.TempDir() and migrates it.
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "status.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

// seeder writes rows through the store's own functions.
type seeder struct {
	t  *testing.T
	db *sql.DB
}

func (s seeder) must(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

// day claims a scan day and, with outcome != "", finishes it.
func (s seeder) day(team, day string, claimed time.Time, outcome string, finished time.Time) {
	s.t.Helper()
	_, _, err := store.ClaimDay(s.t.Context(), s.db, team, day, claimed)
	s.must(err)
	if outcome != "" {
		_, err := store.FinishDay(s.t.Context(), s.db, team, day, outcome, finished)
		s.must(err)
	}
}

// stamp sets a row's created_at, which the schema defaults to the wall clock.
func (s seeder) stamp(table string, id int64, at time.Time) {
	s.t.Helper()
	//nolint:gosec // G202: the table is the caller's literal
	_, err := s.db.ExecContext(s.t.Context(), `UPDATE `+table+` SET created_at = ? WHERE id = ?`,
		at.UTC().Format("2006-01-02T15:04:05Z"), id)
	s.must(err)
}

// call records a call of kind on day; nano nil is unpriced.
func (s seeder) call(team, day, kind string, nano *int64) {
	s.t.Helper()
	at, err := time.Parse(time.DateOnly, day)
	s.must(err)
	s.callAt(at, callSpec{team: team, project: "P", repo: "r", day: day, kind: kind, profile: "m", nano: nano})
}

// callSpec is a model call: tokens are uncached input, cache read, cache
// write, output and reasoning; profile "" is a call that never answered.
type callSpec struct {
	team, project, repo, day, kind, profile string
	scan                                    int64
	round                                   int
	outcome                                 llm.Outcome
	nano                                    *int64
	tokens                                  [5]int64
	took                                    time.Duration
}

func (s seeder) callAt(at time.Time, c callSpec) {
	s.t.Helper()
	site := store.CallSite{TeamSlug: c.team, Project: c.project, Repo: c.repo, Day: c.day, Kind: c.kind, Round: c.round}
	if c.scan != 0 {
		site.ScanID = &c.scan
	}
	cost := llm.CallCost{Answered: c.profile != "", Profile: c.profile, NanoUSD: c.nano, Total: c.took}
	if c.tokens != [5]int64{} {
		in := c.tokens[0] + c.tokens[1] + c.tokens[2]
		cost.InputTokens, cost.InputUncachedTokens, cost.CacheReadTokens = &in, &c.tokens[0], &c.tokens[1]
		cost.CacheWriteTokens, cost.OutputTokens, cost.ReasoningTokens = &c.tokens[2], &c.tokens[3], &c.tokens[4]
	}
	id, err := store.InsertCall(s.t.Context(), s.db, store.CallOf(site, c.outcome, cost))
	s.must(err)
	s.stamp("calls", id, at)
}

func newScan(team, project, repo, commit string, total int) store.NewScan {
	return store.NewScan{TeamSlug: team, Project: project, Repo: repo, Branch: "main", CommitID: commit,
		OrderHash: "h", FilesTotal: total}
}

// ended is a scan run and ended with status (reason "" for none): one completed
// without a reason has read all of its 30 files, any other none.
func (s seeder) ended(team, project, repo, commit, status, reason string, started, finished time.Time) int64 {
	s.t.Helper()
	id, err := store.InsertScan(s.t.Context(), s.db, newScan(team, project, repo, commit, 30), started)
	s.must(err)
	s.must(store.SetRepoProfile(s.t.Context(), s.db, id, `{"frameworks":["`+markProfile+`"]}`))
	if status == store.ScanCompleted && reason == "" {
		s.must(store.AdvanceCursor(s.t.Context(), s.db, id, store.Advance{Done: true, Scanned: 30}, finished))
	}
	s.must(store.EndScan(s.t.Context(), s.db, id, status, reason, finished))
	return id
}

// running is the team's running scan with done files of total (scanned
// and skipped), its last chunk at updated.
func (s seeder) running(team, project, repo, commit string, total, scanned, skipped int, started, updated time.Time) int64 {
	s.t.Helper()
	id, err := store.InsertScan(s.t.Context(), s.db, newScan(team, project, repo, commit, total), started)
	s.must(err)
	if scanned+skipped > 0 {
		site := store.FindingSite{ScanID: id, TeamSlug: team, Project: project, Repo: repo, Day: updated.Format(time.DateOnly)}
		call := store.CallOf(store.CallSite{TeamSlug: team, Project: project, Repo: repo, ScanID: &id, Day: site.Day,
			Kind: store.CallScan}, llm.OutcomeOK, llm.CallCost{})
		_, err := store.CommitChunk(s.t.Context(), s.db, store.ChunkWrite{Site: site, Call: call,
			Next: chunk.Cursor{Index: scanned + skipped}, Scanned: scanned, Skipped: skipped}, updated)
		s.must(err)
	}
	return id
}

// completed is a scan completed over total files, skipped of them unread;
// reason store.EndChunkLimit or "".
func (s seeder) completed(team, project, repo, reason string, total, skipped int, finished time.Time) int64 {
	s.t.Helper()
	id, err := store.InsertScan(s.t.Context(), s.db, newScan(team, project, repo, "0123456789abcdef", total), finished.Add(-time.Hour))
	s.must(err)
	s.must(store.AdvanceCursor(s.t.Context(), s.db, id,
		store.Advance{Done: true, Scanned: total - skipped, Skipped: skipped}, finished))
	s.must(store.EndScan(s.t.Context(), s.db, id, store.ScanCompleted, reason, finished))
	return id
}

func (s seeder) fetch(team, repo, outcome string, took time.Duration, size *int64, at time.Time) {
	s.t.Helper()
	s.must(store.InsertFetch(s.t.Context(), s.db, store.Fetch{TeamSlug: team, Project: "P", Repo: repo, Outcome: outcome,
		Duration: took, SizeBytes: size}, at))
}

func (s seeder) forgeError(team string, at time.Time) {
	s.t.Helper()
	s.must(store.InsertForgeError(s.t.Context(), s.db, store.ForgeError{TeamSlug: team, Method: "GET", Status: 502}, at))
}

func (s seeder) tooLarge(team, project, repo string, at time.Time) {
	s.t.Helper()
	_, err := store.InsertTooLargeScan(s.t.Context(), s.db, newScan(team, project, repo, "0123456789abcdef", 0), at)
	s.must(err)
}

// findings writes n findings in status for scanID, every text a marker.
func (s seeder) findings(scanID int64, team, project, repo, status string, n int) {
	s.t.Helper()
	rows := make([]store.Finding, 0, n)
	reason, proof := markJudge, []string{markProof}
	for i := range n {
		rows = append(rows, store.Finding{ScanID: scanID, TeamSlug: team, Project: project, Repo: repo, Day: "2026-12-14",
			File: markFile, Line: i + 1, EndLine: i + 2, Category: markCategory, Headline: markHeadline,
			Explanation: markExplain, Attack: markAttack, Evidence: []string{markEvidence}, EvidenceHashes: []string{"x"},
			Related: []string{markRelated}, Fingerprint: "fp", Status: status, JudgeReason: &reason, Proof: proof})
	}
	_, err := store.InsertFindings(s.t.Context(), s.db, rows)
	s.must(err)
}

// reported writes n findings of category in status, created at and posted in
// a report PR at reported (zero: never).
func (s seeder) reported(team, project, repo, category, status string, n int, at, reported time.Time) {
	s.t.Helper()
	for range n {
		f := store.Finding{ScanID: 1, TeamSlug: team, Project: project, Repo: repo, Day: at.Format(time.DateOnly),
			File: markFile, Line: 1, EndLine: 1, Category: category, Headline: markHeadline, Explanation: markExplain,
			Attack: markAttack, Evidence: []string{markEvidence}, EvidenceHashes: []string{"x"}, Fingerprint: "fp", Status: status}
		if !reported.IsZero() {
			f.ReportedAt = &reported
		}
		ids, err := store.InsertFindings(s.t.Context(), s.db, []store.Finding{f})
		s.must(err)
		s.stamp("findings", ids[0], at)
	}
}

// fixed records the fix call for the finding id, a tenth of a cent, and what
// it came to; the call is the finding's scan's.
func (s seeder) fixed(id int64, team, project, repo string, at time.Time, fix store.FindingFix) {
	s.t.Helper()
	cost := llm.CallCost{Answered: true, Profile: "gpt-5.5", NanoUSD: nano(0.001)}
	var scanID int64
	s.must(s.db.QueryRowContext(s.t.Context(), `SELECT scan_id FROM findings WHERE id = ?`, id).Scan(&scanID))
	s.must(store.CommitFix(s.t.Context(), s.db, store.CallOf(store.CallSite{TeamSlug: team, Project: project, Repo: repo, ScanID: &scanID,
		Day: at.Format(time.DateOnly), Kind: store.CallFix}, llm.OutcomeOK, cost), id, fix))
}

// fixStates writes a critical finding per kind of patch proposal for scanID,
// created at: a replacement, a hint alone, none for want of budget, and a
// secret, which gets none.
func (s seeder) fixStates(scanID int64, team, project, repo string, at time.Time) {
	s.t.Helper()
	add := func(f store.Finding) int64 {
		critical := "critical"
		f.ScanID, f.TeamSlug, f.Project, f.Repo, f.Day = scanID, team, project, repo, at.Format(time.DateOnly)
		f.Status, f.JudgeReason, f.EvidenceHashes, f.Fingerprint = store.FindingCritical, &critical, []string{f.Headline}, "fp"
		ids, err := store.InsertFindings(s.t.Context(), s.db, []store.Finding{f})
		s.must(err)
		s.stamp("findings", ids[0], at)
		return ids[0]
	}
	s.fixed(add(store.Finding{File: "internal/account/lookup.go", Line: 88, EndLine: 90, Category: "injection",
		Headline:    "SQL injection in the account lookup",
		Explanation: "The account id from the query string is concatenated into the statement.",
		Attack:      "GET /accounts?id=1' OR '1'='1 returns every account.",
		Evidence:    []string{`q := "SELECT * FROM accounts WHERE id = '" + id + "'"`, `rows, err := db.Query(q)`},
		Proof:       []string{`id := r.URL.Query().Get("id")`}}), team, project, repo, at,
		store.FindingFix{Status: store.FixProposed, Line: 88, EndLine: 90,
			Replacement: "const q = \"SELECT * FROM accounts WHERE id = ?\"\n\nrows, err := db.Query(q, id)\nif err != nil {\n\treturn nil, err\n}",
			Hint:        "Bind the id as a parameter instead of building the statement from it."})
	s.fixed(add(store.Finding{File: "internal/refund/handler.go", Line: 31, EndLine: 47, Category: "auth_bypass",
		Headline:    "Refunds are approved without a role check",
		Explanation: "The handler only checks that somebody is logged in.",
		Evidence:    []string{"svc.Approve(ctx, req.RefundID)"}, Proof: []string{`mux.Handle("/refunds/approve", loggedIn(approve))`}}),
		team, project, repo, at, store.FindingFix{Status: store.FixHintOnly, Reason: "no_replacement",
			Hint: "Require the approver role in the route and check it again in svc.Approve."})
	skipped := add(store.Finding{File: "internal/hook/fetch.go", Line: 19, EndLine: 19, Category: "ssrf",
		Headline: "The callback URL is fetched unchecked", Explanation: "Any host a caller names is requested from inside the network.",
		Evidence: []string{"http.Get(cb.URL)"}})
	s.must(store.SkipFix(s.t.Context(), s.db, store.CallSite{TeamSlug: team, Project: project, Repo: repo, ScanID: &scanID},
		[]int64{skipped}, store.FixReasonDayCost))
	add(store.Finding{File: "config/prod.yaml", Line: 7, EndLine: 7, Category: "hardcoded_secret", HasSecret: true,
		Headline: "Database password in the production config", Explanation: "Everyone who can read the repository can log in.",
		Evidence: []string{"password: example"}})
}

// prStep is a state a report PR moved to.
type prStep struct {
	state string
	at    time.Time
}

// prRun opens the repo's report PR prID at opened and takes it through the
// steps.
func (s seeder) prRun(team, project, repo string, prID int, opened time.Time, steps ...prStep) {
	s.t.Helper()
	id, err := store.InsertPR(s.t.Context(), s.db, store.NewPR{TeamSlug: team, Project: project, Repo: repo,
		Branch: "maloney/security-scan", CommitID: "c"}, opened)
	s.must(err)
	s.must(store.SetPROpened(s.t.Context(), s.db, id, prID, opened))
	for _, st := range steps {
		s.must(store.SetPRState(s.t.Context(), s.db, id, st.state, st.at))
	}
}

// pr opens the repo's report PR; prID 0 leaves it opening.
func (s seeder) pr(team, project, repo string, prID int, at time.Time) {
	s.t.Helper()
	row, err := store.InsertPR(s.t.Context(), s.db, store.NewPR{TeamSlug: team, Project: project, Repo: repo,
		Branch: "maloney/security-scan-2026-12-14", CommitID: "c"}, at)
	s.must(err)
	if prID > 0 {
		s.must(store.SetPROpened(s.t.Context(), s.db, row, prID, at))
	}
}

func nano(usd float64) *int64 {
	n := int64(usd * 1e9)
	return &n
}
