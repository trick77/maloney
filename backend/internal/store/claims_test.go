package store

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/onboarding"
)

const (
	srvA = "https://bitbucket-a.test"
	srvB = "https://bitbucket-b.test"
)

func whole(key string) config.ProjectScope { return config.ProjectScope{Key: key} }

func repos(key string, rs ...string) config.ProjectScope {
	return config.ProjectScope{Key: key, Repos: rs}
}

func mustAdd(t *testing.T, c *Claims, team, server string, scopes ...config.ProjectScope) []string {
	t.Helper()
	got, err := c.AddClaims(t.Context(), team, server, scopes, "team:"+team)
	if err != nil {
		t.Fatalf("AddClaims(%s, %v): %v", team, scopes, err)
	}
	return got
}

func mustList(t *testing.T, c *Claims, team string) []config.ProjectScope {
	t.Helper()
	got, err := c.ListClaims(t.Context(), team)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAddClaimsOwnTargets(t *testing.T) {
	c := NewClaims(openTestDB(t))
	if got := mustAdd(t, c, "a", srvA, repos("PAY", "r1", "r2"), repos("CORE", "x")); !slices.Equal(got, []string{"PAY/r1", "PAY/r2", "CORE/x"}) {
		t.Errorf("new = %v", got)
	}
	// Held already: not new, not a conflict, not a unique violation.
	if got := mustAdd(t, c, "a", srvA, repos("pay", "r1")); len(got) != 0 || got == nil {
		t.Errorf("re-claim = %#v, want empty, non-nil", got)
	}
	// The whole project replaces the team's repo claims on it.
	if got := mustAdd(t, c, "a", srvA, whole("pay")); !slices.Equal(got, []string{"pay"}) {
		t.Errorf("whole = %v", got)
	}
	// A repo the whole project covers is not new.
	if got := mustAdd(t, c, "a", srvA, repos("PAY", "r9"), whole("PAY")); len(got) != 0 {
		t.Errorf("covered = %v", got)
	}
	want := []config.ProjectScope{whole("pay"), repos("CORE", "x")}
	if got := mustList(t, c, "a"); !reflect.DeepEqual(got, want) {
		t.Errorf("list = %+v, want %+v", got, want)
	}
	var n int
	if err := c.DB.QueryRow(`SELECT count(*) FROM claims WHERE project_key = 'PAY' COLLATE NOCASE`).Scan(&n); err != nil || n != 1 {
		t.Errorf("PAY rows = %d, %v; want the one whole-project row", n, err)
	}
}

func TestAddClaimsConflicts(t *testing.T) {
	c := NewClaims(openTestDB(t))
	mustAdd(t, c, "a", srvA, repos("PAY", "r1"), whole("CORE"))
	for _, tc := range []struct {
		name  string
		scope config.ProjectScope
		want  onboarding.ClaimConflict
	}{
		{"same repo", repos("PAY", "r1"), onboarding.ClaimConflict{Project: "PAY", Repo: "r1", OtherTeam: "a"}},
		{"whole over a repo claim", whole("pay"), onboarding.ClaimConflict{Project: "pay", OtherTeam: "a"}},
		{"repo under a whole claim", repos("core", "z"), onboarding.ClaimConflict{Project: "core", Repo: "z", OtherTeam: "a"}},
		{"whole over a whole claim", whole("CORE"), onboarding.ClaimConflict{Project: "CORE", OtherTeam: "a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The first scope is free: all or nothing keeps it out too.
			_, err := c.AddClaims(t.Context(), "b", srvA, []config.ProjectScope{whole("FREE"), tc.scope}, "team:b")
			var conflict *onboarding.ClaimConflict
			if !errors.As(err, &conflict) || *conflict != tc.want {
				t.Fatalf("err = %v, want conflict %+v", err, tc.want)
			}
			if got := mustList(t, c, "b"); len(got) != 0 {
				t.Errorf("b holds %+v after a refused claim", got)
			}
		})
	}
	// Another repo of the project, and the same targets on another server,
	// are free.
	if got := mustAdd(t, c, "b", srvA, repos("PAY", "r2")); !slices.Equal(got, []string{"PAY/r2"}) {
		t.Errorf("other repo = %v", got)
	}
	if got := mustAdd(t, c, "b", srvB, whole("PAY"), whole("CORE")); !slices.Equal(got, []string{"PAY", "CORE"}) {
		t.Errorf("other server = %v", got)
	}
}

// Two teams claiming overlapping targets at once: the write transaction
// serializes them, exactly one wins.
func TestAddClaimsConcurrent(t *testing.T) {
	c := NewClaims(openTestDB(t))
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, tc := range []struct {
		team  string
		scope config.ProjectScope
	}{{"a", whole("PAY")}, {"b", repos("PAY", "r1")}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = c.AddClaims(t.Context(), tc.team, srvA, []config.ProjectScope{tc.scope}, "x")
		}()
	}
	wg.Wait()
	var conflicts, ok int
	for _, err := range errs {
		var conflict *onboarding.ClaimConflict
		switch {
		case err == nil:
			ok++
		case errors.As(err, &conflict):
			conflicts++
		default:
			t.Errorf("err = %v", err)
		}
	}
	if ok != 1 || conflicts != 1 {
		t.Errorf("ok %d, conflicts %d; want one each", ok, conflicts)
	}
}

func TestListClaimsOrder(t *testing.T) {
	c := NewClaims(openTestDB(t))
	mustAdd(t, c, "a", srvA, repos("B", "r1"))
	mustAdd(t, c, "a", srvA, whole("A"))
	mustAdd(t, c, "a", srvA, repos("C", "r2"))
	mustAdd(t, c, "a", srvB, repos("b", "r3"))
	mustAdd(t, c, "a", srvA, whole("D"))
	mustAdd(t, c, "z", srvA, whole("Z"))
	want := []config.ProjectScope{whole("A"), whole("D"), repos("B", "r1", "r3"), repos("C", "r2")}
	if got := mustList(t, c, "a"); !reflect.DeepEqual(got, want) {
		t.Errorf("list = %+v, want %+v", got, want)
	}
	if got := mustList(t, c, "nobody"); got != nil {
		t.Errorf("no claims = %+v", got)
	}
	all, err := c.All(t.Context())
	if err != nil || len(all) != 6 || all[3] != (onboarding.StoredClaim{Team: "a", Server: srvB, Project: "b", Repo: "r3"}) {
		t.Errorf("All = %+v, %v", all, err)
	}
}

// ClaimsOn returns only the claims made on the given server: one made on the
// team's old server is inert on its new one.
func TestClaimsOnOneServer(t *testing.T) {
	c := NewClaims(openTestDB(t))
	mustAdd(t, c, "a", srvA, whole("CORE"), repos("PAY", "r1"))
	mustAdd(t, c, "a", srvB, whole("WEB"), repos("PAY", "r2"))
	mustAdd(t, c, "z", srvB, whole("Z"))
	for srv, want := range map[string][]config.ProjectScope{
		srvA: {whole("CORE"), repos("PAY", "r1")},
		srvB: {whole("WEB"), repos("PAY", "r2")},
	} {
		got, err := c.ClaimsOn(t.Context(), "a", srv)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("ClaimsOn(%s) = %+v, %v; want %+v", srv, got, err, want)
		}
	}
	if got, err := c.ClaimsOn(t.Context(), "a", "https://bitbucket-c.test"); err != nil || got != nil {
		t.Errorf("no claims there = %+v, %v", got, err)
	}
}

func TestRemoveClaims(t *testing.T) {
	c := NewClaims(openTestDB(t))
	mustAdd(t, c, "a", srvA, repos("PAY", "r1", "r2", "r3"), whole("CORE"))
	mustAdd(t, c, "b", srvA, repos("PAY", "r4"))
	got, err := c.RemoveClaims(t.Context(), "a", []config.ProjectScope{repos("pay", "r2")})
	if err != nil || !slices.Equal(got, []string{"PAY/r2"}) {
		t.Fatalf("repo = %v, %v", got, err)
	}
	got, err = c.RemoveClaims(t.Context(), "a", []config.ProjectScope{whole("pay"), whole("core"), whole("NONE")})
	if err != nil || !slices.Equal(got, []string{"PAY/r1", "PAY/r3", "CORE"}) {
		t.Fatalf("whole = %v, %v", got, err)
	}
	if got, err := c.RemoveClaims(t.Context(), "a", []config.ProjectScope{whole("PAY")}); err != nil || got == nil || len(got) != 0 {
		t.Errorf("nothing left = %#v, %v", got, err)
	}
	if left := mustList(t, c, "b"); !reflect.DeepEqual(left, []config.ProjectScope{repos("PAY", "r4")}) {
		t.Errorf("b = %+v", left)
	}
}

// Repo slugs compare without case everywhere a claim is matched: Bitbucket's
// `ledger` is the repo teams.yaml or a body spells `Ledger`.
func TestClaimsRepoSlugCase(t *testing.T) {
	db := openTestDB(t)
	c := NewClaims(db)
	mustAdd(t, c, "a", srvA, repos("PAY", "Ledger"))
	// Re-claiming it in another spelling is held already: no unique violation.
	if got := mustAdd(t, c, "a", srvA, repos("pay", "ledger")); len(got) != 0 || got == nil {
		t.Errorf("own re-claim = %#v, want empty, non-nil", got)
	}
	// Another team cannot claim it in another spelling.
	_, err := c.AddClaims(t.Context(), "b", srvA, []config.ProjectScope{repos("PAY", "ledger")}, "team:b")
	var conflict *onboarding.ClaimConflict
	if !errors.As(err, &conflict) || conflict.OtherTeam != "a" {
		t.Fatalf("err = %v, want a conflict with a", err)
	}
	// The unique index alone refuses the second spelling too.
	if _, err := db.Exec(`INSERT INTO claims (team_slug, server, project_key, repo_slug, claimed_by)
		VALUES ('b', ?, 'PAY', 'LEDGER', 'x')`, srvA); err == nil {
		t.Error("index takes PAY/LEDGER next to PAY/Ledger")
	}

	// The runner stored the scan in Bitbucket's spelling.
	if _, err := db.Exec(`INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status)
		VALUES ('a', 'PAY', 'ledger', 'm', 'c', 'completed')`); err != nil {
		t.Fatal(err)
	}
	if n, err := c.CountScans(t.Context(), "a", "PAY", "Ledger"); err != nil || n != 1 {
		t.Errorf("CountScans = %d, %v", n, err)
	}
	if n, err := c.PurgeScans(t.Context(), "a", "PAY", "Ledger"); err != nil || n != 1 {
		t.Errorf("PurgeScans = %d, %v", n, err)
	}
	got, err := c.RemoveClaims(t.Context(), "a", []config.ProjectScope{repos("PAY", "LEDGER")})
	if err != nil || !slices.Equal(got, []string{"PAY/Ledger"}) {
		t.Errorf("RemoveClaims = %v, %v", got, err)
	}
}

func TestPurgeScans(t *testing.T) {
	db := openTestDB(t)
	c := NewClaims(db)
	seq := 0
	seed := func(team, project, repo string) {
		t.Helper()
		seq++
		for _, q := range []string{
			`INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status) VALUES (?, ?, ?, 'm', 'c', 'completed')`,
			`INSERT INTO findings (scan_id, team_slug, project_key, repo_slug, day, file, line, end_line, category, headline,
				explanation, attack, fingerprint, status) VALUES (1, ?, ?, ?, '2026-12-14', 'a.go', 1, 1, 'xss', 'h', 'e', 'x', 'fp', 'critical')`,
			`INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id, comment_id, muted_by)
				VALUES (?, ?, ?, 'a.go', '[]', ?4, 1, 1, 'x')`,
			`INSERT INTO prs (team_slug, project_key, repo_slug, branch, commit_id, state) VALUES (?, ?, ?, 'b', 'c', 'merged')`,
			`INSERT INTO notices (team_slug, project_key, repo_slug, pr_id, root_comment_id) VALUES (?, ?, ?, 1, ?4)`,
			`INSERT INTO pr_events (team_slug, project_key, repo_slug, pr_row_id, state) VALUES (?, ?, ?, 1, 'merged')`,
			`INSERT INTO fetches (team_slug, project_key, repo_slug, outcome, duration_ms) VALUES (?, ?, ?, 'ok', 1)`,
			`INSERT INTO scanned_files (team_slug, project_key, repo_slug, path, file_oid, scan_id, scanned_at)
				VALUES (?, ?, ?, 'f' || ?4, 'oid', 1, '2026-12-14T03:00:00Z')`,
			`INSERT OR IGNORE INTO client_only_repos (team_slug, project_key, repo_slug, seen_at)
				VALUES (?, ?, ?, '2026-12-14T03:00:00Z')`,
			`INSERT INTO calls (team_slug, project_key, repo_slug, day, kind, outcome) VALUES (?, ?, ?, '2026-12-14', 'scan', 'ok')`,
		} {
			args := []any{team, project, repo}
			if strings.Contains(q, "?4") {
				args = append(args, seq)
			}
			if _, err := db.Exec(q, args...); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	seed("a", "PAY", "r1")
	seed("a", "PAY", "r1")
	seed("a", "PAY", "r2")
	seed("a", "CORE", "r1")
	seed("b", "PAY", "r1")
	count := func(table, team string) int {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM `+table+` WHERE team_slug = ?`, team).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if n, err := c.CountScans(t.Context(), "a", "pay", "r1"); err != nil || n != 2 {
		t.Errorf("CountScans(repo) = %d, %v", n, err)
	}
	if n, err := c.CountScans(t.Context(), "a", "PAY", ""); err != nil || n != 3 {
		t.Errorf("CountScans(project) = %d, %v", n, err)
	}
	if n := count("scans", "a"); n != 4 {
		t.Fatalf("a dry count deleted: %d scans left", n)
	}
	if n, err := c.PurgeScans(t.Context(), "a", "pay", "r1"); err != nil || n != 2 {
		t.Fatalf("PurgeScans(repo) = %d, %v", n, err)
	}
	if n, err := c.PurgeScans(t.Context(), "a", "PAY", ""); err != nil || n != 1 {
		t.Fatalf("PurgeScans(project) = %d, %v", n, err)
	}
	for _, table := range purgeTables {
		if n := count(table, "a"); n != 1 {
			t.Errorf("%s: team a keeps %d rows, want CORE's 1", table, n)
		}
		if n := count(table, "b"); n != 1 {
			t.Errorf("%s: team b keeps %d rows, want 1", table, n)
		}
	}
	if n := count("calls", "a"); n != 4 {
		t.Errorf("calls of a = %d, want all 4: the ledger stays", n)
	}
}

// Unclaim drops the claims on the given server and purges the data in one
// transaction: a purge that fails leaves the claim standing, and a claim on
// another server stays.
func TestUnclaim(t *testing.T) {
	db := openTestDB(t)
	c := NewClaims(db)
	mustAdd(t, c, "a", srvA, repos("PAY", "r1", "r2"))
	mustAdd(t, c, "a", srvB, repos("PAY", "r1"))
	for range 2 {
		if _, err := db.Exec(`INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status)
			VALUES ('a', 'PAY', 'r1', 'm', 'c', 'completed')`); err != nil {
			t.Fatal(err)
		}
	}
	scans := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM scans`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The trigger fires per deleted row, so the purge has a notice to delete.
	if _, err := db.Exec(`INSERT INTO notices (team_slug, project_key, repo_slug, pr_id, root_comment_id)
		VALUES ('a', 'PAY', 'r1', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER fail_purge BEFORE DELETE ON notices BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	target := []onboarding.Target{{Project: "PAY", Repo: "r1"}}
	if _, _, err := c.Unclaim(t.Context(), "a", srvA, []config.ProjectScope{repos("PAY", "r1")}, target); err == nil {
		t.Fatal("a failing purge was swallowed")
	}
	if got, _ := c.ClaimsOn(t.Context(), "a", srvA); !reflect.DeepEqual(got, []config.ProjectScope{repos("PAY", "r1", "r2")}) || scans() != 2 {
		t.Fatalf("after a failed Unclaim: claims %+v, scans %d; want both untouched", got, scans())
	}
	if _, err := db.Exec(`DROP TRIGGER fail_purge`); err != nil {
		t.Fatal(err)
	}

	dropped, purged, err := c.Unclaim(t.Context(), "a", srvA, []config.ProjectScope{repos("pay", "R1")}, target)
	if err != nil || !slices.Equal(dropped, []string{"PAY/r1"}) || !slices.Equal(purged, []int{2}) {
		t.Fatalf("Unclaim = %v, %v, %v", dropped, purged, err)
	}
	if got, _ := c.ClaimsOn(t.Context(), "a", srvA); !reflect.DeepEqual(got, []config.ProjectScope{repos("PAY", "r2")}) {
		t.Errorf("claims on A = %+v", got)
	}
	if got, _ := c.ClaimsOn(t.Context(), "a", srvB); !reflect.DeepEqual(got, []config.ProjectScope{repos("PAY", "r1")}) {
		t.Errorf("claims on B = %+v, want the other server's claim kept", got)
	}
	if scans() != 0 {
		t.Errorf("scans left = %d", scans())
	}
}
