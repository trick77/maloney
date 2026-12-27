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

// call records a call of kind on day; nano nil is unpriced.
func (s seeder) call(team, day, kind string, nano *int64) {
	s.t.Helper()
	site := store.CallSite{TeamSlug: team, Project: "P", Repo: "r", Day: day, Kind: kind}
	cost := llm.CallCost{Answered: true, Profile: "m", NanoUSD: nano}
	_, err := store.InsertCall(s.t.Context(), s.db, store.CallOf(site, llm.OutcomeOK, cost))
	s.must(err)
}

func newScan(team, project, repo, commit string, total int) store.NewScan {
	return store.NewScan{TeamSlug: team, Project: project, Repo: repo, Branch: "main", CommitID: commit,
		OrderHash: "h", FilesTotal: total}
}

// ended is a scan run and ended with status (reason "" for none).
func (s seeder) ended(team, project, repo, commit, status, reason string, started, finished time.Time) int64 {
	s.t.Helper()
	id, err := store.InsertScan(s.t.Context(), s.db, newScan(team, project, repo, commit, 30), started)
	s.must(err)
	s.must(store.SetRepoProfile(s.t.Context(), s.db, id, `{"frameworks":["`+markProfile+`"]}`))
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
