package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/trick77/maloney/internal/scan"
)

// Recheck is the judge's answer on one open finding a completed scan missed.
type Recheck struct {
	FindingID int64
	// Held: the judge still rates it a flaw (critical or not critical).
	Held bool
	// Seen is the finding as it stands in the file now (scan.Standing), stored
	// as the sighting of a held one; unused otherwise.
	Seen scan.Finding
}

// CommitRecheck stores a judge run on open findings in one transaction: its
// calls (JudgeCalls), a sighting per held finding, and the others resolved
// (ResolvedJudgeCleared). A finding muted or resolved since the caller read it
// is left as it is.
//
// The sighting is a repeat row of site's scan, and the judged row keeps its
// verdict: the file then counts as seen at that blob, so the finding is not
// checked again until the file changes, and the status page and the report
// show today's line and commit (flawSeen).
func CommitRecheck(ctx context.Context, db *sql.DB, site FindingSite, run scan.JudgeRun, checks []Recheck, now time.Time) error {
	return inTx(ctx, db, func(tx *sql.Tx) error {
		calls := JudgeCalls(CallSite{TeamSlug: site.TeamSlug, Project: site.Project, Repo: site.Repo,
			ScanID: &site.ScanID, Day: site.Day}, run)
		for _, c := range calls {
			if _, err := InsertCall(ctx, tx, c); err != nil {
				return err
			}
		}
		var cleared []int64
		for _, c := range checks {
			if !c.Held {
				cleared = append(cleared, c.FindingID)
				continue
			}
			if err := insertSighting(ctx, tx, site, c); err != nil {
				return err
			}
		}
		return resolve(ctx, tx, site.ScanID, cleared, ResolvedJudgeCleared, now)
	})
}

// insertSighting stores a held finding as seen by site's scan, unless it is no
// longer open. It may carry a secret when the judged row may, whatever its cut
// evidence still shows: a report comment is built from the sighting.
func insertSighting(ctx context.Context, q Querier, site FindingSite, c Recheck) error {
	var secret bool
	err := q.QueryRowContext(ctx, `
		SELECT has_secret FROM findings WHERE id = ? AND status IN (?, ?) AND resolved_at IS NULL`,
		c.FindingID, FindingCritical, FindingNotCritical).Scan(&secret)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("recheck finding %d: %w", c.FindingID, err)
	}
	row := FindingOf(site, c.Seen, FindingRepeat)
	row.RepeatOf, row.FileOID = &c.FindingID, nonEmpty(site.FileOIDs[c.Seen.File])
	row.HasSecret = row.HasSecret || secret
	_, err = insertFinding(ctx, q, row)
	return err
}
