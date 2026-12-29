package store

import (
	"context"
	"fmt"
	"time"
)

// OpenFindings are the repo's judged findings (critical and not critical) no
// scan found fixed yet, by file, then oldest first: what a new scan checks
// against its commit (NewScan.Fixed). A repeat is none, the row it repeats
// stands for it; nor is a muted finding, which the mute settles for good.
func OpenFindings(ctx context.Context, q Querier, team, project, repo string) ([]Finding, error) {
	return queryFindings(ctx, q, findingSelect+`
		WHERE f.team_slug = ? AND f.project_key = ? AND f.repo_slug = ? AND f.status IN (?, ?) AND f.resolved_at IS NULL
		ORDER BY f.file, f.id`, team, project, repo, FindingCritical, FindingNotCritical)
}

// resolve marks the findings fixed as of scan scanID. One muted or resolved
// since the caller read it is left as it is.
func resolve(ctx context.Context, q Querier, scanID int64, findingIDs []int64, now time.Time) error {
	for _, id := range findingIDs {
		if _, err := q.ExecContext(ctx, `
			UPDATE findings SET resolved_at = ?, resolved_scan_id = ?
			WHERE id = ? AND status IN (?, ?) AND resolved_at IS NULL`,
			formatTime(now), scanID, id, FindingCritical, FindingNotCritical); err != nil {
			return fmt.Errorf("resolve finding %d: %w", id, err)
		}
	}
	return nil
}

// reopen opens a resolved finding again, found again by a scan; false when it
// was not resolved.
func reopen(ctx context.Context, q Querier, findingID int64) (bool, error) {
	res, err := q.ExecContext(ctx, `
		UPDATE findings SET resolved_at = NULL, resolved_scan_id = NULL WHERE id = ? AND resolved_at IS NOT NULL`, findingID)
	if err != nil {
		return false, fmt.Errorf("reopen finding %d: %w", findingID, err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
