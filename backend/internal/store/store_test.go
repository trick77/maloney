package store

import (
	"database/sql"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/trick77/ship/kit/migrate"
	"github.com/trick77/ship/kit/schemadoc"
)

// openTestDB opens a real SQLite file in t.TempDir() and migrates it. A real
// file rather than :memory:, so WAL, busy_timeout and foreign_keys behave as
// in production.
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return db
}

// TestSchemaDoc keeps docs/schema.md in step with the migrations and the
// model.go row types.
func TestSchemaDoc(t *testing.T) {
	db := openTestDB(t)
	s, err := schemadoc.Describe(t.Context(), db, schemadoc.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	es, err := schemadoc.Entities(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := schemadoc.Render(s, es)
	if err != nil {
		t.Fatal(err)
	}
	schemadoc.Golden(t, doc, filepath.Join("..", "..", "..", "docs", "schema.md"))
}

// A second Migrate is every start after the first: nothing re-runs.
func TestMigrateTwice(t *testing.T) {
	db := openTestDB(t)
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	files, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	if n != len(files) {
		t.Errorf("schema_migrations = %d rows, want %d", n, len(files))
	}
}

// firstScan inserts a scan with the columns of 0001 alone.
func firstScan(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status, started_at, updated_at)
		VALUES ('a', 'P', 'r', 'main', 'c1', 'running', ?1, ?1)`, formatTime(t0))
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// A database 0.0.1 left behind (0001 alone, a scan in it) takes the later
// migrations: the scan reads back with no chunks counted.
func TestMigrateFromFirstRelease(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	first, err := migrationsFS.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := migrate.Up(t.Context(), db, fstest.MapFS{"0001_init.sql": {Data: first}},
		migrate.Options{Dialect: migrate.SQLite}); err != nil {
		t.Fatal(err)
	}
	id := firstScan(t, db)
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatalf("Migrate over 0001: %v", err)
	}
	s := mustScan(t)(GetScan(t.Context(), db, id))
	if s.ChunksScanned != 0 || s.FilesUnchanged != 0 || s.CommitID != "c1" {
		t.Errorf("scan after migrating = %+v", s)
	}
	if _, err := db.Exec(`UPDATE scans SET chunks_scanned = -1 WHERE id = ?`, id); err == nil {
		t.Error("negative chunks_scanned accepted")
	}
}

// A database before 0003 (0001 and 0002, a finding in it) takes 0003: the
// finding reads back with no comment failures counted, and a negative count
// is refused.
func TestMigrateCommentFailures(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	before := fstest.MapFS{}
	for _, name := range []string{"0001_init.sql", "0002_chunks_scanned.sql"} {
		body, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = &fstest.MapFile{Data: body}
	}
	if _, err := migrate.Up(t.Context(), db, before, migrate.Options{Dialect: migrate.SQLite}); err != nil {
		t.Fatal(err)
	}
	scanID := firstScan(t, db)
	const id = 7
	if _, err := db.Exec(`
		INSERT INTO findings (id, scan_id, team_slug, project_key, repo_slug, day, file, line, end_line, category,
		       headline, explanation, attack, fingerprint, status)
		VALUES (?, ?, 'a', 'P', 'r', '2026-12-14', 'api/orders.go', 5, 5, 'xss', 'h', 'e', 'a', 'fp', 'unjudged')`,
		id, scanID); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatalf("Migrate over 0002: %v", err)
	}
	fs, err := ScanFindings(t.Context(), db, scanID)
	if err != nil || len(fs) != 1 || fs[0].ID != id || fs[0].CommentFailures != 0 || fs[0].Line != 5 || fs[0].FileOID != nil {
		t.Fatalf("findings after migrating = %+v, %v", fs, err)
	}
	if _, err := db.Exec(`UPDATE findings SET comment_failures = -1 WHERE id = ?`, id); err == nil {
		t.Error("negative comment_failures accepted")
	}
	if _, err := db.Exec(`UPDATE findings SET resolved_reason = 'x' WHERE id = ?`, id); err == nil {
		t.Error("an unknown resolved_reason accepted")
	}
}

// A database before 0004 takes it: the PRs in it get the events prs still
// knows.
func TestMigrateStats(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	before := fstest.MapFS{}
	for _, name := range []string{"0001_init.sql", "0002_chunks_scanned.sql", "0003_comment_failures.sql"} {
		body, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = &fstest.MapFile{Data: body}
	}
	if _, err := migrate.Up(t.Context(), db, before, migrate.Options{Dialect: migrate.SQLite}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO prs (id, team_slug, project_key, repo_slug, branch, commit_id, pr_id, state, created_at, closed_at) VALUES
		(1, 'a', 'P', 'r1', 'b', 'c', NULL, 'opening', '2026-12-14T02:00:00Z', NULL),
		(2, 'a', 'P', 'r2', 'b', 'c', 17, 'open', '2026-12-14T03:00:00Z', NULL),
		(3, 'b', 'Q', 'r3', 'b', 'c', 18, 'declined', '2026-12-14T04:00:00Z', '2026-12-14T05:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatalf("Migrate over 0003: %v", err)
	}
	for id, want := range map[int64][]PREvent{
		1: {{PRRowID: 1, TeamSlug: "a", Project: "P", Repo: "r1", State: PROpening, CreatedAt: t0}},
		2: {{PRRowID: 2, TeamSlug: "a", Project: "P", Repo: "r2", State: PROpen, CreatedAt: t0.Add(time.Hour)}},
		3: {{PRRowID: 3, TeamSlug: "b", Project: "Q", Repo: "r3", State: PROpen, CreatedAt: t0.Add(2 * time.Hour)},
			{PRRowID: 3, TeamSlug: "b", Project: "Q", Repo: "r3", State: PRDeclined, CreatedAt: t0.Add(3 * time.Hour)}},
	} {
		if got := prEvents(t, db, id); !slices.Equal(got, want) {
			t.Errorf("events of pr row %d = %+v, want %+v", id, got, want)
		}
	}
}

// findingRows are the findings as stored, by id, every column by its name.
func findingRows(t *testing.T, db *sql.DB) map[int64]map[string]any {
	t.Helper()
	rows, err := db.Query(`SELECT * FROM findings`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	out := map[int64]map[string]any{}
	for rows.Next() {
		vals, dest := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			dest[i] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
		r := map[string]any{}
		for i, c := range cols {
			r[c] = vals[i]
		}
		out[r["id"].(int64)] = r
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A database before 0008 takes it: its findings keep every value, the resolve
// reasons included, and judge_cleared is a reason from then on.
func TestMigrateJudgeCleared(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	before := fstest.MapFS{}
	for _, name := range []string{"0001_init.sql", "0002_chunks_scanned.sql", "0003_comment_failures.sql", "0004_stats.sql",
		"0005_lifecycle.sql", "0006_scanned_files.sql", "0007_team_notes.sql"} {
		body, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = &fstest.MapFile{Data: body}
	}
	if _, err := migrate.Up(t.Context(), db, before, migrate.Options{Dialect: migrate.SQLite}); err != nil {
		t.Fatal(err)
	}
	scanID := firstScan(t, db)
	if _, err := db.Exec(`
		INSERT INTO findings (id, scan_id, team_slug, project_key, repo_slug, day, file, line, end_line, category,
		       headline, explanation, attack, evidence, evidence_hashes, related, fingerprint, has_secret, status,
		       judge_reason, proof, scan_pr_id, comment_id, reported_at, created_at, comment_failures, file_oid,
		       resolved_at, resolved_scan_id, resolved_reason) VALUES
		(1, ?1, 'a', 'P', 'r', '2026-12-14', 'a.go', 5, 6, 'xss', 'h1', 'e1', 'a1', '["x"]', '["hx"]', '["R"]', 'f1', 1,
		 'critical', 'critical', '["p"]', 3, 500, '2026-12-14T03:00:00Z', '2026-12-14T02:00:00Z', 2, 'oid1',
		 '2026-12-15T02:00:00Z', 8, 'gone'),
		(2, ?1, 'a', 'P', 'r', '2026-12-14', 'b.go', 7, 7, 'idor', 'h2', 'e2', 'a2', '["y"]', '["hy"]', '[]', 'f2', 0,
		 'not_critical', 'limited_impact', '[]', NULL, NULL, NULL, '2026-12-14T02:00:01Z', 0, 'oid2',
		 '2026-12-16T02:00:00Z', 9, 'not_found_again'),
		(3, ?1, 'a', 'P', 'r', '2026-12-14', 'c.go', 9, 9, 'idor', 'h3', 'e3', 'a3', '["z"]', '["hz"]', '[]', 'f3', 0,
		 'critical', 'critical', '["q"]', NULL, NULL, NULL, '2026-12-14T02:00:02Z', 0, NULL, NULL, NULL, NULL)`,
		scanID); err != nil {
		t.Fatal(err)
	}
	want := findingRows(t, db)
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatalf("Migrate over 0007: %v", err)
	}
	got := findingRows(t, db)
	if len(want) != 3 || len(got) != len(want) {
		t.Fatalf("findings = %d before, %d after migrating; want 3", len(want), len(got))
	}
	for id, cols := range want {
		for col, v := range cols {
			if g, ok := got[id][col]; !ok || !reflect.DeepEqual(g, v) {
				t.Errorf("finding %d: %s = %v (there: %t) after migrating, want %v", id, col, g, ok, v)
			}
		}
	}
	for _, reason := range []string{ResolvedGone, ResolvedNotFoundAgain, ResolvedJudgeCleared} {
		if _, err := db.Exec(`UPDATE findings SET resolved_reason = ? WHERE id = 3`, reason); err != nil {
			t.Errorf("resolved_reason %s: %v", reason, err)
		}
	}
	if _, err := db.Exec(`UPDATE findings SET resolved_reason = 'x' WHERE id = 3`); err == nil {
		t.Error("an unknown resolved_reason accepted")
	}
}

func TestOpenFailsOnUnwritablePath(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing", "dir", "test.db")); err == nil {
		t.Error("Open in a missing directory succeeded")
	}
}

func TestMigrateNamesTheFailingMigration(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE scans (wrong INTEGER)`); err != nil {
		t.Fatal(err)
	}
	err = Migrate(t.Context(), db)
	if err == nil {
		t.Fatal("Migrate against a conflicting table succeeded")
	}
	var n int
	if qerr := db.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&n); qerr != nil {
		t.Fatal(qerr)
	}
	if n != 0 {
		t.Errorf("a failed migration was recorded (%d rows)", n)
	}
	var days int
	if qerr := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'days'`).Scan(&days); qerr != nil {
		t.Fatal(qerr)
	}
	if days != 0 {
		t.Error("a failed migration left a table behind")
	}
}

// The constraints the scan relies on: the CHECK sets as model.go spells
// them, the JSON array columns, the unique indexes.
func TestSchemaConstraints(t *testing.T) {
	db := openTestDB(t)
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mustFail := func(what, q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err == nil {
			t.Errorf("%s: accepted, want refused", what)
		}
	}

	mustExec(`INSERT INTO scans (id, team_slug, project_key, repo_slug, branch, commit_id, status, repo_profile)
		VALUES (1, 'a', 'P', 'r', 'master', 'abc', ?, '{"frameworks":["spring"]}')`, ScanRunning)
	mustFail("second running scan of a team",
		`INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status)
		 VALUES ('a', 'P', 'r2', 'master', 'def', 'running')`)
	for _, status := range []string{ScanCompleted, ScanAbandoned, ScanTooLarge} {
		mustExec(`INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status)
			VALUES ('a', 'P', 'r2', 'master', 'def', ?)`, status)
	}
	mustFail("unknown scan status", `INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status)
		VALUES ('a', 'P', 'r3', 'master', 'def', 'paused')`)
	mustFail("negative next_index", `UPDATE scans SET next_index = -1 WHERE id = 1`)
	var orderHash string
	if err := db.QueryRow(`SELECT order_hash FROM scans WHERE id = 1`).Scan(&orderHash); err != nil || orderHash != "" {
		t.Errorf("order_hash = %q, %v; want empty by default", orderHash, err)
	}
	mustExec(`UPDATE scans SET order_hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' WHERE id = 1`)
	mustFail("NULL order_hash", `UPDATE scans SET order_hash = NULL WHERE id = 1`)

	mustExec(`INSERT INTO days (team_slug, day, scan_id) VALUES ('a', '2026-12-14', 1)`)
	mustFail("day not YYYY-MM-DD", `INSERT INTO days (team_slug, day) VALUES ('a', '14.12.2026')`)
	mustFail("second row for a team and day", `INSERT INTO days (team_slug, day) VALUES ('a', '2026-12-14')`)

	for _, kind := range []string{CallProfile, CallScan, CallJudge} {
		mustExec(`INSERT INTO calls (team_slug, project_key, repo_slug, scan_id, day, kind, outcome)
			VALUES ('a', 'P', 'r', 1, '2026-12-14', ?, 'ok')`, kind)
	}
	mustFail("unknown call kind", `INSERT INTO calls (team_slug, project_key, repo_slug, day, kind, outcome)
		VALUES ('a', 'P', 'r', '2026-12-14', 'agent', 'ok')`)
	mustExec(`INSERT INTO calls (team_slug, project_key, repo_slug, scan_id, day, kind, outcome, round)
		VALUES ('a', 'P', 'r', 1, '2026-12-14', ?, 'ok', 3)`, CallJudge)
	mustFail("negative round", `INSERT INTO calls (team_slug, project_key, repo_slug, day, kind, outcome, round)
		VALUES ('a', 'P', 'r', '2026-12-14', 'judge', 'ok', -1)`)
	mustFail("warnings not an array", `INSERT INTO calls (team_slug, project_key, repo_slug, day, kind, outcome, warnings)
		VALUES ('a', 'P', 'r', '2026-12-14', 'scan', 'ok', '"x"')`)

	mustExec(`INSERT INTO prs (id, team_slug, project_key, repo_slug, branch, commit_id, state)
		VALUES (1, 'a', 'P', 'r', 'maloney/security-scan-2026-12-14', 'abc', 'opening')`)
	mustFail("second live PR in a repo",
		`INSERT INTO prs (team_slug, project_key, repo_slug, branch, commit_id, state)
		 VALUES ('a', 'P', 'r', 'maloney/x', 'abc', 'open')`)
	mustExec(`INSERT INTO prs (team_slug, project_key, repo_slug, branch, commit_id, state)
		VALUES ('b', 'P', 'r', 'maloney/x', 'abc', 'open')`)

	insertFinding := `INSERT INTO findings (id, scan_id, team_slug, project_key, repo_slug, day, file, line, end_line,
		category, headline, explanation, attack, evidence, fingerprint, status)
		VALUES (?, 1, 'a', 'P', 'r', '2026-12-14', 'a.go', 1, 2, 'injection', 'h', 'e', 'x', ?, 'fp', ?)`
	for i, status := range []string{FindingDroppedValidation, FindingRepeat, FindingUnjudged,
		FindingJudgedDropped, FindingNotCritical, FindingCritical, FindingMuted} {
		mustExec(insertFinding, i+1, `["db.Query(q)"]`, status)
	}
	mustFail("unknown finding status", insertFinding, 100, `[]`, "maybe")
	mustFail("evidence not an array", insertFinding, 101, `{}`, FindingCritical)
	mustFail("has_secret not 0/1",
		`UPDATE findings SET has_secret = 2 WHERE id = 1`)
	mustExec(`UPDATE findings SET evidence_hashes = '["h1"]' WHERE id = 1`)
	mustFail("evidence_hashes of a finding not an array",
		`UPDATE findings SET evidence_hashes = 'h1' WHERE id = 1`)

	mustExec(`INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id,
		comment_id, muted_by) VALUES ('a', 'P', 'r', 'a.go', '["h1","h2"]', 6, 1, 10, 'alice')`)
	mustFail("second mute of one finding",
		`INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id,
		 comment_id, muted_by) VALUES ('a', 'P', 'r', 'a.go', '["h1"]', 6, 1, 11, 'bob')`)
	mustFail("evidence_hashes not an array",
		`INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id,
		 comment_id, muted_by) VALUES ('a', 'P', 'r', 'a.go', 'h1', 5, 1, 12, 'bob')`)

	mustExec(`INSERT INTO notices (team_slug, project_key, repo_slug, pr_id, root_comment_id)
		VALUES ('a', 'P', 'r', 1, 10)`)
	mustFail("second notice in a thread", `INSERT INTO notices (team_slug, project_key, repo_slug, pr_id, root_comment_id)
		VALUES ('a', 'P', 'r', 1, 10)`)

	insertEvent := `INSERT INTO pr_events (pr_row_id, team_slug, project_key, repo_slug, state) VALUES (1, 'a', 'P', 'r', ?)`
	for _, state := range []string{PROpening, PROpen, PRDeclined, PRMerged, PRDeleted} {
		mustExec(insertEvent, state)
	}
	mustFail("unknown pr event state", insertEvent, "reopened")

	insertFetch := `INSERT INTO fetches (team_slug, project_key, repo_slug, outcome, duration_ms, size_bytes)
		VALUES ('a', 'P', 'r', ?, ?, ?)`
	for _, outcome := range []string{FetchOK, FetchTooLarge, FetchFailed} {
		mustExec(insertFetch, outcome, 0, nil)
	}
	mustFail("unknown fetch outcome", insertFetch, "maybe", 0, nil)
	mustFail("negative duration_ms", insertFetch, FetchOK, -1, nil)
	mustFail("NULL duration_ms", insertFetch, FetchOK, nil, nil)
	mustFail("negative size_bytes", insertFetch, FetchOK, 0, -1)

	insertForgeError := `INSERT INTO forge_errors (team_slug, method, status) VALUES ('a', 'GET', ?)`
	mustExec(insertForgeError, 0)
	mustFail("negative forge error status", insertForgeError, -1)

	insertClaim := `INSERT INTO claims (team_slug, server, project_key, repo_slug, claimed_by) VALUES (?, ?, ?, ?, 'x')`
	mustExec(insertClaim, "a", "https://bb", "PAY", "")
	mustExec(insertClaim, "a", "https://bb", "PAY", "r1")
	mustExec(insertClaim, "b", "https://other", "PAY", "")
	mustFail("second holder of a project, other case", insertClaim, "b", "https://bb", "pay", "")
	mustFail("second holder of a repo", insertClaim, "b", "https://bb", "Pay", "r1")
	mustFail("empty project key", insertClaim, "a", "https://bb", "", "")
	mustFail("empty server", insertClaim, "a", "", "X", "")
}
