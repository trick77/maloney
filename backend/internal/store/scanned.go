package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ReadFile is a file a scan read whole, with its git blob id at the scan's
// commit.
type ReadFile struct {
	Path string
	OID  string
}

// recordRead records the files as read by the running scan, a file read
// before with its new blob id. Runs in the transaction that moves the cursor
// past them.
func recordRead(ctx context.Context, tx *sql.Tx, scanID int64, files []ReadFile, now time.Time) error {
	for _, f := range files {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO scanned_files (team_slug, project_key, repo_slug, path, file_oid, scan_id, scanned_at)
			SELECT team_slug, project_key, repo_slug, ?, ?, id, ? FROM scans WHERE id = ?
			ON CONFLICT (team_slug, project_key, repo_slug, path) DO UPDATE
			SET file_oid = excluded.file_oid, scan_id = excluded.scan_id, scanned_at = excluded.scanned_at`,
			f.Path, f.OID, formatTime(now), scanID); err != nil {
			return fmt.Errorf("record file read by scan %d: %w", scanID, err)
		}
	}
	return nil
}

// forgetFiles removes the rows of the scan's files to read (NewScan.Forget),
// one statement a path: a path need not be UTF-8, which a JSON list would
// change.
func forgetFiles(ctx context.Context, tx *sql.Tx, s NewScan) error {
	for _, p := range s.Forget {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM scanned_files WHERE team_slug = ? AND project_key = ? AND repo_slug = ? AND path = ?`,
			s.TeamSlug, s.Project, s.Repo, p); err != nil {
			return fmt.Errorf("forget file: %w", err)
		}
	}
	return nil
}

// KnownFiles are the repo's files the scans read, by path.
func KnownFiles(ctx context.Context, q Querier, team, project, repo string) (map[string]KnownFile, error) {
	out := map[string]KnownFile{}
	err := eachRow(ctx, q, "known files", func(rows *sql.Rows) error {
		var f KnownFile
		var at string
		if err := rows.Scan(&f.TeamSlug, &f.Project, &f.Repo, &f.Path, &f.FileOID, &f.ScanID, &at, &f.Unsettled); err != nil {
			return err
		}
		var err error
		if f.ScannedAt, err = parseTime("scanned_at", at); err != nil {
			return err
		}
		out[f.Path] = f
		return nil
	}, `SELECT r.team_slug, r.project_key, r.repo_slug, r.path, r.file_oid, r.scan_id, r.scanned_at,
		       EXISTS (SELECT 1 FROM findings f
		               WHERE f.team_slug = r.team_slug AND f.project_key = r.project_key AND f.repo_slug = r.repo_slug
		                 AND f.file = r.path
		                 AND (f.scan_id = r.scan_id AND f.status = ?
		                      OR s.status IS NOT ? AND f.status IN (?, ?) AND f.resolved_at IS NULL))
		FROM scanned_files r LEFT JOIN scans s ON s.id = r.scan_id
		WHERE r.team_slug = ? AND r.project_key = ? AND r.repo_slug = ?`,
		FindingUnjudged, ScanCompleted, FindingCritical, FindingNotCritical, team, project, repo)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FileCoverages are the team's repos with a scan that saw their files, by
// project key and repo slug.
func FileCoverages(ctx context.Context, q Querier, team string) ([]FileCoverage, error) {
	var out []FileCoverage
	err := eachRow(ctx, q, "file coverage", func(rows *sql.Rows) error {
		var c FileCoverage
		var known int
		if err := rows.Scan(&c.Project, &c.Repo, &c.Read, &c.Unchanged, &c.Total, &c.ClientUnread, &known); err != nil {
			return err
		}
		if known > 0 || c.Read == 0 {
			// More known than there are: a release left files out under a
			// running scan (ResetCursor).
			left := max(0, c.Total-known)
			c.Left = &left
		}
		out = append(out, c)
		return nil
	}, `SELECT s.project_key, s.repo_slug, s.files_scanned, s.files_unchanged, s.files_total + s.files_unchanged,
		       s.files_client_unread,
		       (SELECT count(*) FROM scanned_files r
		        WHERE r.team_slug = s.team_slug AND r.project_key = s.project_key AND r.repo_slug = s.repo_slug)
		FROM scans s
		WHERE s.id IN (SELECT max(id) FROM scans WHERE team_slug = ? AND status IS NOT ? GROUP BY project_key, repo_slug)
		ORDER BY s.project_key, s.repo_slug`, team, ScanTooLarge)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// OldestRead is when the repo's file read longest ago was read, nil when no
// file of it is known.
func OldestRead(ctx context.Context, q Querier, team, project, repo string) (*time.Time, error) {
	var at *string
	if err := q.QueryRowContext(ctx, `
		SELECT min(scanned_at) FROM scanned_files WHERE team_slug = ? AND project_key = ? AND repo_slug = ?`,
		team, project, repo).Scan(&at); err != nil {
		return nil, fmt.Errorf("oldest file read: %w", err)
	}
	return parseTimePtr("scanned_at", at)
}
