package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/onboarding"
)

// Claims is onboarding.ClaimStore on the claims table, plus the purge of a
// team's scan data on a target. Every write runs in one transaction, which
// the driver opens BEGIN IMMEDIATE: concurrent claims are serialized, so the
// overlap check and the insert see the same table.
type Claims struct{ DB *sql.DB }

var _ onboarding.ClaimStore = (*Claims)(nil)

// NewClaims is the claim store on db.
func NewClaims(db *sql.DB) *Claims { return &Claims{DB: db} }

// AddClaims claims scopes for the team on server, all or nothing: a target
// another team holds on server (project keys without case; a whole project
// against any repo claim on it, and the reverse) returns
// *onboarding.ClaimConflict and writes nothing. Returns the targets that are
// new (`KEY`, `KEY/repo`, in scopes' spelling), never nil: a repo the team's
// own whole-project claim covers, or one it already holds, is not new; a
// whole-project claim replaces the team's own repo claims on that project.
func (c *Claims) AddClaims(ctx context.Context, teamSlug, server string, scopes []config.ProjectScope, claimedBy string) ([]string, error) {
	added := []string{}
	err := inTx(ctx, c.DB, func(tx *sql.Tx) error {
		for _, s := range scopes {
			if s.Repos == nil {
				isNew, err := addWhole(ctx, tx, teamSlug, server, s.Key, claimedBy)
				if err != nil {
					return err
				}
				if isNew {
					added = append(added, s.Key)
				}
				continue
			}
			for _, r := range s.Repos {
				isNew, err := addRepo(ctx, tx, teamSlug, server, s.Key, r, claimedBy)
				if err != nil {
					return err
				}
				if isNew {
					added = append(added, s.Key+"/"+r)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}

// otherHolder is the first other team holding a claim on server and project
// that collides with repo: any claim on the project for a whole-project repo
// "", else the whole project or that repo. "" for none. Keys and slugs
// compare without case, as the forge's do.
func otherHolder(ctx context.Context, tx *sql.Tx, team, server, project, repo string) (string, error) {
	var other string
	err := tx.QueryRowContext(ctx, `
		SELECT team_slug FROM claims
		WHERE server = ? AND project_key = ? COLLATE NOCASE AND team_slug <> ?
		  AND (? = '' OR repo_slug = '' OR repo_slug = ? COLLATE NOCASE)
		ORDER BY id LIMIT 1`, server, project, team, repo, repo).Scan(&other)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("check claim: %w", err)
	}
	return other, nil
}

func addWhole(ctx context.Context, tx *sql.Tx, team, server, project, by string) (bool, error) {
	other, err := otherHolder(ctx, tx, team, server, project, "")
	if err != nil {
		return false, err
	}
	if other != "" {
		return false, &onboarding.ClaimConflict{Project: project, OtherTeam: other}
	}
	var held int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM claims
		WHERE team_slug = ? AND server = ? AND project_key = ? COLLATE NOCASE AND repo_slug = ''`,
		team, server, project).Scan(&held); err != nil {
		return false, fmt.Errorf("check claim: %w", err)
	}
	if held > 0 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM claims WHERE team_slug = ? AND server = ? AND project_key = ? COLLATE NOCASE`,
		team, server, project); err != nil {
		return false, fmt.Errorf("replace repo claims: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO claims (team_slug, server, project_key, repo_slug, claimed_by) VALUES (?, ?, ?, '', ?)`,
		team, server, project, by); err != nil {
		return false, fmt.Errorf("insert claim: %w", err)
	}
	return true, nil
}

func addRepo(ctx context.Context, tx *sql.Tx, team, server, project, repo, by string) (bool, error) {
	other, err := otherHolder(ctx, tx, team, server, project, repo)
	if err != nil {
		return false, err
	}
	if other != "" {
		return false, &onboarding.ClaimConflict{Project: project, Repo: repo, OtherTeam: other}
	}
	var held int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM claims
		WHERE team_slug = ? AND server = ? AND project_key = ? COLLATE NOCASE
		  AND (repo_slug = '' OR repo_slug = ? COLLATE NOCASE)`,
		team, server, project, repo).Scan(&held); err != nil {
		return false, fmt.Errorf("check claim: %w", err)
	}
	if held > 0 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO claims (team_slug, server, project_key, repo_slug, claimed_by) VALUES (?, ?, ?, ?, ?)`,
		team, server, project, repo, by); err != nil {
		return false, fmt.Errorf("insert claim: %w", err)
	}
	return true, nil
}

// RemoveClaims drops the team's claims named in scopes, on any server: a
// whole-project scope drops every claim the team has on the project (the
// project and its repos), a repo scope that repo's claim. Project keys
// compare without case. Returns what was dropped in the stored spelling,
// never nil.
func (c *Claims) RemoveClaims(ctx context.Context, teamSlug string, scopes []config.ProjectScope) ([]string, error) {
	var dropped []string
	err := inTx(ctx, c.DB, func(tx *sql.Tx) error {
		var err error
		dropped, err = removeClaims(ctx, tx, teamSlug, "", scopes)
		return err
	})
	if err != nil {
		return nil, err
	}
	return dropped, nil
}

// Unclaim gives targets up in one transaction: it drops the team's claims
// on server named in drop (as RemoveClaims, but on that server only; a claim
// on another server is inert and stays), then purges the team's scan data
// on each of purge (as PurgeScans). Claim and data go in one commit: a
// purge before the drop left a window in which the runner still found the
// target held and could start a scan nothing purged afterwards. Returns what
// was dropped, never nil, and the scans deleted per purge target, in purge's
// order.
func (c *Claims) Unclaim(ctx context.Context, teamSlug, server string, drop []config.ProjectScope,
	purge []onboarding.Target) ([]string, []int, error) {
	var dropped []string
	purged := make([]int, len(purge))
	err := inTx(ctx, c.DB, func(tx *sql.Tx) error {
		var err error
		if dropped, err = removeClaims(ctx, tx, teamSlug, server, drop); err != nil {
			return err
		}
		for i, t := range purge {
			if purged[i], err = purgeScans(ctx, tx, teamSlug, t.Project, t.Repo); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return dropped, purged, nil
}

// removeClaims drops the team's claims named in scopes, on server or, for
// server "", on any. Returns what was dropped in the stored spelling, never
// nil.
func removeClaims(ctx context.Context, tx *sql.Tx, teamSlug, server string, scopes []config.ProjectScope) ([]string, error) {
	dropped := []string{}
	for _, s := range scopes {
		repos := s.Repos
		if repos == nil {
			repos = []string{""}
		}
		for _, r := range repos {
			rows, err := tx.QueryContext(ctx, `
				DELETE FROM claims
				WHERE team_slug = ? AND (? = '' OR server = ?)
				  AND project_key = ? COLLATE NOCASE AND (? = '' OR repo_slug = ? COLLATE NOCASE)
				RETURNING project_key, repo_slug`, teamSlug, server, server, s.Key, r, r)
			if err != nil {
				return nil, fmt.Errorf("remove claims: %w", err)
			}
			keys, err := targetKeys(rows)
			if err != nil {
				return nil, err
			}
			dropped = append(dropped, keys...)
		}
	}
	return dropped, nil
}

// targetKeys reads (project_key, repo_slug) rows as `KEY` / `KEY/repo`.
func targetKeys(rows *sql.Rows) ([]string, error) {
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var project, repo string
		if err := rows.Scan(&project, &repo); err != nil {
			return nil, fmt.Errorf("scan claim: %w", err)
		}
		out = append(out, onboarding.Target{Project: project, Repo: repo}.Key())
	}
	return out, rows.Err()
}

// ClaimsOn returns the team's claims on server, the team's current
// Forge.BaseURL: whole projects first, then repo claims grouped per project,
// both in first-claimed order. A claim made on another server is inert: a
// project key is unique per server only, so after the team's url changed the
// same key names another project there, one the team never proved admin on.
func (c *Claims) ClaimsOn(ctx context.Context, teamSlug, server string) ([]config.ProjectScope, error) {
	return c.list(ctx, `SELECT project_key, repo_slug FROM claims WHERE team_slug = ? AND server = ? ORDER BY id`,
		teamSlug, server)
}

// ListClaims returns the team's claims on any server, as ClaimsOn orders
// them. It ignores the server the claim was proven on: callers that act on
// the claims go through ClaimsOn with the team's current url.
func (c *Claims) ListClaims(ctx context.Context, teamSlug string) ([]config.ProjectScope, error) {
	return c.list(ctx, `SELECT project_key, repo_slug FROM claims WHERE team_slug = ? ORDER BY id`, teamSlug)
}

// list reads (project_key, repo_slug) rows in claim order as ClaimsOn
// returns them.
func (c *Claims) list(ctx context.Context, query string, args ...any) ([]config.ProjectScope, error) {
	rows, err := c.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list claims: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var whole, repos []config.ProjectScope
	wholeAt, reposAt := map[string]bool{}, map[string]int{}
	for rows.Next() {
		var project, repo string
		if err := rows.Scan(&project, &repo); err != nil {
			return nil, fmt.Errorf("scan claim: %w", err)
		}
		key := strings.ToUpper(project)
		if repo == "" {
			if !wholeAt[key] {
				wholeAt[key] = true
				whole = append(whole, config.ProjectScope{Key: project})
			}
			continue
		}
		i, seen := reposAt[key]
		if !seen {
			reposAt[key] = len(repos)
			repos = append(repos, config.ProjectScope{Key: project, Repos: []string{repo}})
			continue
		}
		repos[i].Repos = append(repos[i].Repos, repo)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := whole
	for _, s := range repos {
		// A whole-project claim replaces the repo claims on its project, so
		// both never stand together; should they, the project wins.
		if !wholeAt[strings.ToUpper(s.Key)] {
			out = append(out, s)
		}
	}
	return out, nil
}

// All lists every stored claim, oldest first, for the boot check
// (onboarding.YAMLOverlaps).
func (c *Claims) All(ctx context.Context) ([]onboarding.StoredClaim, error) {
	rows, err := c.DB.QueryContext(ctx, `
		SELECT team_slug, server, project_key, repo_slug FROM claims ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list claims: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []onboarding.StoredClaim
	for rows.Next() {
		var cl Claim
		if err := rows.Scan(&cl.TeamSlug, &cl.Server, &cl.Project, &cl.Repo); err != nil {
			return nil, fmt.Errorf("scan claim: %w", err)
		}
		out = append(out, onboarding.StoredClaim{Team: cl.TeamSlug, Server: cl.Server, Project: cl.Project, Repo: cl.Repo})
	}
	return out, rows.Err()
}

// targetWhere selects a team's rows on a project and, unless repo is "", one
// repo of it, both without case: a claim spelled `Ledger` covers the rows the
// runner stored in the forge's spelling. Its arguments are targetArgs.
const targetWhere = `team_slug = ? AND project_key = ? COLLATE NOCASE AND (? = '' OR repo_slug = ? COLLATE NOCASE)`

// purgeTables are the tables PurgeScans empties for a target, scans first.
// calls is not among them: it is the cost ledger.
// Nor is forge_errors: its rows name no repo.
var purgeTables = []string{"scans", "findings", "mutes", "prs", "notices", "pr_events", "fetches",
	"scanned_files", "client_only_repos"}

// purgeStatements are purgeTables' deletes, spelled out: constant SQL.
var purgeStatements = []string{
	`DELETE FROM scans WHERE ` + targetWhere,
	`DELETE FROM findings WHERE ` + targetWhere,
	`DELETE FROM mutes WHERE ` + targetWhere,
	`DELETE FROM prs WHERE ` + targetWhere,
	`DELETE FROM notices WHERE ` + targetWhere,
	`DELETE FROM pr_events WHERE ` + targetWhere,
	`DELETE FROM fetches WHERE ` + targetWhere,
	`DELETE FROM scanned_files WHERE ` + targetWhere,
	`DELETE FROM client_only_repos WHERE ` + targetWhere,
}

func targetArgs(team, project, repo string) []any { return []any{team, project, repo, repo} }

// PurgeScans deletes the team's scan data on the target (repoSlug "" = the
// whole project) in one transaction: its rows in purgeTables. Only the team's
// own rows: another team's on a project that changed hands stay. Returns the
// number of scans deleted.
func (c *Claims) PurgeScans(ctx context.Context, teamSlug, projectKey, repoSlug string) (int, error) {
	var n int
	err := inTx(ctx, c.DB, func(tx *sql.Tx) error {
		var err error
		n, err = purgeScans(ctx, tx, teamSlug, projectKey, repoSlug)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// purgeScans is PurgeScans inside tx.
func purgeScans(ctx context.Context, tx *sql.Tx, teamSlug, projectKey, repoSlug string) (int, error) {
	var n int
	for i, stmt := range purgeStatements {
		res, err := tx.ExecContext(ctx, stmt, targetArgs(teamSlug, projectKey, repoSlug)...)
		if err != nil {
			return 0, fmt.Errorf("purge %s: %w", purgeTables[i], err)
		}
		if i == 0 {
			k, err := res.RowsAffected()
			if err != nil {
				return 0, err
			}
			n = int(k)
		}
	}
	return n, nil
}

// CountScans is the number of scans PurgeScans would delete, for a dry run.
func (c *Claims) CountScans(ctx context.Context, teamSlug, projectKey, repoSlug string) (int, error) {
	var n int
	if err := c.DB.QueryRowContext(ctx, `SELECT count(*) FROM scans WHERE `+targetWhere,
		targetArgs(teamSlug, projectKey, repoSlug)...).Scan(&n); err != nil {
		return 0, fmt.Errorf("count scans: %w", err)
	}
	return n, nil
}
