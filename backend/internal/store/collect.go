package store

import (
	"context"
	"fmt"
	"time"
)

// InsertFetch records one clone fetch, created_at = now; f's ID and CreatedAt
// are ignored.
func InsertFetch(ctx context.Context, q Querier, f Fetch, now time.Time) error {
	// Not millis: duration_ms is NOT NULL, a fetch under 1 ms is 0.
	if _, err := q.ExecContext(ctx, `
		INSERT INTO fetches (team_slug, project_key, repo_slug, scan_id, outcome, duration_ms, size_bytes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		f.TeamSlug, f.Project, f.Repo, f.ScanID, f.Outcome, f.Duration.Milliseconds(), f.SizeBytes, formatTime(now)); err != nil {
		return fmt.Errorf("insert fetch: %w", err)
	}
	return nil
}

// InsertForgeError records one failed forge API request, created_at = now;
// e's ID and CreatedAt are ignored.
func InsertForgeError(ctx context.Context, q Querier, e ForgeError, now time.Time) error {
	if _, err := q.ExecContext(ctx, `
		INSERT INTO forge_errors (team_slug, scan_id, method, status, created_at)
		VALUES (?, ?, ?, ?, ?)`,
		e.TeamSlug, e.ScanID, e.Method, e.Status, formatTime(now)); err != nil {
		return fmt.Errorf("insert forge error: %w", err)
	}
	return nil
}
