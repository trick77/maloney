package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"github.com/trick77/maloney/internal/scan"
)

// SetRepoProfile stores a scan's repository profile, the JSON
// scan.ProfileResult carries.
func SetRepoProfile(ctx context.Context, q Querier, scanID int64, profile string) error {
	res, err := q.ExecContext(ctx, `UPDATE scans SET repo_profile = ? WHERE id = ?`, profile, scanID)
	if err != nil {
		return fmt.Errorf("set repo profile: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("set repo profile: scan %d not found", scanID)
	}
	return nil
}

// Verdict is the judge's checked verdict on one stored finding: its status
// (FindingCritical, FindingNotCritical or FindingJudgedDropped), the reason
// and, for a critical one, the proof.
type Verdict struct {
	FindingID int64
	Status    string
	Reason    string
	Proof     []string
}

// VerdictOf is a judged candidate's verdict on finding id; false when the
// judge gave it none, so the row stays unjudged.
func VerdictOf(id int64, j scan.JudgedCandidate) (Verdict, bool) {
	if !j.Judged {
		return Verdict{}, false
	}
	status := FindingNotCritical
	switch j.Verdict {
	case scan.VerdictCritical:
		status = FindingCritical
	case scan.VerdictDropped:
		status = FindingJudgedDropped
	}
	return Verdict{FindingID: id, Status: status, Reason: j.Reason, Proof: j.Proof}, true
}

// judgedStatuses are the statuses a verdict may set.
var judgedStatuses = []string{FindingCritical, FindingNotCritical, FindingJudgedDropped}

// SetVerdicts stores one judge run's verdicts in one transaction: status,
// judge_reason and proof. Each finding must still be unjudged; one that is
// not, or a status no verdict sets, rolls the whole run back.
func SetVerdicts(ctx context.Context, db *sql.DB, vs []Verdict) error {
	return inTx(ctx, db, func(tx *sql.Tx) error {
		for _, v := range vs {
			if !slices.Contains(judgedStatuses, v.Status) {
				return fmt.Errorf("verdict on finding %d: status %q is no verdict", v.FindingID, v.Status)
			}
			proof, err := jsonList(v.Proof)
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `
				UPDATE findings SET status = ?, judge_reason = ?, proof = ?
				WHERE id = ? AND status = ?`, v.Status, v.Reason, proof, v.FindingID, FindingUnjudged)
			if err != nil {
				return fmt.Errorf("verdict on finding %d: %w", v.FindingID, err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return fmt.Errorf("verdict on finding %d: no unjudged finding with that id", v.FindingID)
			}
		}
		return nil
	})
}
