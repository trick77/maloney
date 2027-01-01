package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"github.com/trick77/maloney/internal/scan"
)

// SetRepoProfile stores a scan's repository profile, the JSON
// scan.ProfileResult carries, and resets failed_attempts to 0: the failed
// profile calls before it are behind the scan, as a committed chunk's are.
// ErrNotFound when the scan is not there.
func SetRepoProfile(ctx context.Context, q Querier, scanID int64, profile string) error {
	return execOne(ctx, q, fmt.Sprintf("set repo profile of scan %d", scanID),
		`UPDATE scans SET repo_profile = ?, failed_attempts = 0 WHERE id = ?`, profile, scanID)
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

// VerdictsOf are a judge run's verdicts on stored rows, in run order:
// rowOf maps each candidate id to its row (CandidatesOf). A candidate left
// without a verdict, or with an id rowOf does not hold, gives none.
func VerdictsOf(run scan.JudgeRun, rowOf map[int]int64) []Verdict {
	var out []Verdict
	for _, j := range run.Judged {
		id, ok := rowOf[j.Candidate.ID]
		if !ok {
			continue
		}
		if v, ok := VerdictOf(id, j); ok {
			out = append(out, v)
		}
	}
	return out
}

// SetVerdicts stores one judge run's verdicts in one transaction: status,
// judge_reason and proof. Each finding must still be unjudged; one that is
// not, or a status no verdict sets, rolls the whole run back.
func SetVerdicts(ctx context.Context, db *sql.DB, vs []Verdict) error {
	return inTx(ctx, db, func(tx *sql.Tx) error { return setVerdicts(ctx, tx, vs) })
}

// CommitJudgeRun stores a judge run in one transaction: its calls (JudgeCalls
// on site) and its verdicts (VerdictsOf with rowOf), as SetVerdicts does. With
// a verdict stored it resets the failed_attempts of site's scan to 0: they are
// failures in a row, and the verdict lies between those before it and any
// after.
func CommitJudgeRun(ctx context.Context, db *sql.DB, site CallSite, run scan.JudgeRun, rowOf map[int]int64) error {
	return inTx(ctx, db, func(tx *sql.Tx) error {
		for _, c := range JudgeCalls(site, run) {
			if _, err := InsertCall(ctx, tx, c); err != nil {
				return err
			}
		}
		vs := VerdictsOf(run, rowOf)
		if len(vs) > 0 && site.ScanID != nil {
			if err := resetFailures(ctx, tx, *site.ScanID); err != nil {
				return err
			}
		}
		return setVerdicts(ctx, tx, vs)
	})
}

// resetFailures sets the scan's failed_attempts to 0.
func resetFailures(ctx context.Context, q Querier, scanID int64) error {
	if _, err := q.ExecContext(ctx, `UPDATE scans SET failed_attempts = 0 WHERE id = ?`, scanID); err != nil {
		return fmt.Errorf("reset failures of scan %d: %w", scanID, err)
	}
	return nil
}

func setVerdicts(ctx context.Context, q Querier, vs []Verdict) error {
	for _, v := range vs {
		if !slices.Contains(judgedStatuses, v.Status) {
			return fmt.Errorf("verdict on finding %d: status %q is no verdict", v.FindingID, v.Status)
		}
		proof, err := jsonList(v.Proof)
		if err != nil {
			return err
		}
		res, err := q.ExecContext(ctx, `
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
}
