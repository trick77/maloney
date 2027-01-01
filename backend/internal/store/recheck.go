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
// (ResolvedJudgeCleared). A finding resolved since the caller read it, or whose
// flaw a mute silences by now (flawMutes), is left as it is: a mute settles a
// flaw for good, so it is neither seen again nor resolved. With a check stored
// it resets the scan's failed_attempts to 0, as CommitJudgeRun does and for its
// reason: failures in a row, and this answer lies between them.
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
		stored := false
		for _, c := range checks {
			secret, open, err := openFlaw(ctx, tx, c.FindingID)
			if err != nil {
				return err
			}
			if !open {
				continue
			}
			stored = true
			if !c.Held {
				cleared = append(cleared, c.FindingID)
				continue
			}
			if err := insertSighting(ctx, tx, site, c, secret); err != nil {
				return err
			}
		}
		if stored {
			if err := resetFailures(ctx, tx, site.ScanID); err != nil {
				return err
			}
		}
		return resolve(ctx, tx, site.ScanID, cleared, ResolvedJudgeCleared, now)
	})
}

// openFlaw reports whether the judged finding still stands for an open flaw
// (flawOpen), and whether it may carry a secret.
func openFlaw(ctx context.Context, q Querier, findingID int64) (secret, open bool, err error) {
	err = q.QueryRowContext(ctx, `
		SELECT o.has_secret FROM findings o WHERE o.id = ? AND o.status IN (?, ?) AND `+flawOpen,
		findingID, FindingCritical, FindingNotCritical).Scan(&secret)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("recheck finding %d: %w", findingID, err)
	}
	return secret, true, nil
}

// insertSighting stores a held finding as seen by site's scan. It may carry a
// secret when the judged row may (secret), whatever its cut evidence still
// shows: a report comment is built from the sighting.
func insertSighting(ctx context.Context, q Querier, site FindingSite, c Recheck, secret bool) error {
	row := FindingOf(site, c.Seen, FindingRepeat)
	row.RepeatOf, row.FileOID = &c.FindingID, nonEmpty(site.FileOIDs[c.Seen.File])
	row.HasSecret = row.HasSecret || secret
	_, err := insertFinding(ctx, q, row)
	return err
}
