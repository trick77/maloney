package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/trick77/maloney/internal/scan"
)

// FindingSite is where an answer's findings belong: the scan, its team and
// repo, and the scan day.
type FindingSite struct {
	ScanID   int64
	TeamSlug string
	Project  string
	Repo     string
	Day      string
}

// AnswerIDs are the row ids InsertAnswer wrote, in the answer's order.
type AnswerIDs struct {
	Kept    []int64
	Repeats []int64
	Dropped []int64
}

// FindingOf is a finding's row with its identity filled: evidence hashes,
// fingerprint and whether the evidence may carry a secret. status and the
// rest are the caller's.
func FindingOf(site FindingSite, f scan.Finding, status string) Finding {
	return Finding{
		ScanID:         site.ScanID,
		TeamSlug:       site.TeamSlug,
		Project:        site.Project,
		Repo:           site.Repo,
		Day:            site.Day,
		File:           f.File,
		Line:           f.Line,
		EndLine:        f.EndLine,
		Category:       f.Category,
		Headline:       f.Headline,
		Explanation:    f.Explanation,
		Attack:         f.Attack,
		Evidence:       f.Evidence,
		EvidenceHashes: scan.EvidenceHashes(f),
		Related:        f.Related,
		Fingerprint:    scan.Fingerprint(site.Project, site.Repo, f),
		HasSecret:      scan.HasSecret(f),
		Status:         status,
	}
}

// InsertAnswer stores one scan answer in one transaction: the kept findings
// unjudged, each repeat with repeat_of naming its kept row, each drop with
// its reason. A dropped finding is stored as the model sent it, has_secret
// set when its texts were what carried a secret.
func InsertAnswer(ctx context.Context, db *sql.DB, site FindingSite, ans scan.Answer) (AnswerIDs, error) {
	var ids AnswerIDs
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		for _, f := range ans.Kept {
			id, err := insertFinding(ctx, tx, FindingOf(site, f, FindingUnjudged))
			if err != nil {
				return err
			}
			ids.Kept = append(ids.Kept, id)
		}
		for _, r := range ans.Repeats {
			if r.Of < 0 || r.Of >= len(ids.Kept) {
				return fmt.Errorf("repeat of kept finding %d: the answer keeps %d", r.Of, len(ids.Kept))
			}
			row := FindingOf(site, r.Finding, FindingRepeat)
			row.RepeatOf = &ids.Kept[r.Of]
			id, err := insertFinding(ctx, tx, row)
			if err != nil {
				return err
			}
			ids.Repeats = append(ids.Repeats, id)
		}
		for _, d := range ans.Dropped {
			row := FindingOf(site, d.Finding, FindingDroppedValidation)
			row.DropReason = &d.Reason
			// Its headline, explanation or attack carry the secret-like text.
			row.HasSecret = row.HasSecret || d.Reason == scan.DropSecretInText
			id, err := insertFinding(ctx, tx, row)
			if err != nil {
				return err
			}
			ids.Dropped = append(ids.Dropped, id)
		}
		return nil
	})
	if err != nil {
		return AnswerIDs{}, err
	}
	return ids, nil
}

// InsertFindings writes the rows in one transaction and returns their ids
// in input order.
func InsertFindings(ctx context.Context, db *sql.DB, fs []Finding) ([]int64, error) {
	ids := make([]int64, 0, len(fs))
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		for _, f := range fs {
			id, err := insertFinding(ctx, tx, f)
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

func insertFinding(ctx context.Context, q Querier, f Finding) (int64, error) {
	evidence, err := jsonList(f.Evidence)
	if err != nil {
		return 0, err
	}
	hashes, err := jsonList(f.EvidenceHashes)
	if err != nil {
		return 0, err
	}
	related, err := jsonList(f.Related)
	if err != nil {
		return 0, err
	}
	proof, err := jsonList(f.Proof)
	if err != nil {
		return 0, err
	}
	var reported *string
	if f.ReportedAt != nil {
		s := f.ReportedAt.UTC().Format(timeFormat)
		reported = &s
	}
	res, err := q.ExecContext(ctx, `
		INSERT INTO findings (scan_id, team_slug, project_key, repo_slug, day, file, line, end_line,
		       category, headline, explanation, attack, evidence, evidence_hashes, related, fingerprint, has_secret, status,
		       drop_reason, judge_reason, proof, repeat_of, scan_pr_id, comment_id, reported_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ScanID, f.TeamSlug, f.Project, f.Repo, f.Day, f.File, f.Line, f.EndLine,
		f.Category, f.Headline, f.Explanation, f.Attack, evidence, hashes, related, f.Fingerprint, f.HasSecret, f.Status,
		f.DropReason, f.JudgeReason, proof, f.RepeatOf, f.ScanPRID, f.CommentID, reported)
	if err != nil {
		return 0, fmt.Errorf("insert finding: %w", err)
	}
	return res.LastInsertId()
}

// timeFormat is how a timestamp column is written, as the schema's
// strftime defaults write it.
const timeFormat = "2006-01-02T15:04:05Z"

// FileFindings lists every finding stored for one file of a team's repo,
// oldest first, whatever its status: the caller picks the judged ones, the
// reported ones, and compares their EvidenceHashes (KnownFindings).
func FileFindings(ctx context.Context, q Querier, team, project, repo, file string) ([]Finding, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, scan_id, team_slug, project_key, repo_slug, day, file, line, end_line,
		       category, headline, explanation, attack, evidence, evidence_hashes, related, fingerprint, has_secret, status,
		       drop_reason, judge_reason, proof, repeat_of, scan_pr_id, comment_id, reported_at, created_at
		FROM findings
		WHERE team_slug = ? AND project_key = ? AND repo_slug = ? AND file = ?
		ORDER BY id`, team, project, repo, file)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Finding
	for rows.Next() {
		var f Finding
		var evidence, hashes, related, proof, created string
		var reported *string
		if err := rows.Scan(&f.ID, &f.ScanID, &f.TeamSlug, &f.Project, &f.Repo, &f.Day, &f.File, &f.Line, &f.EndLine,
			&f.Category, &f.Headline, &f.Explanation, &f.Attack, &evidence, &hashes, &related, &f.Fingerprint, &f.HasSecret,
			&f.Status, &f.DropReason, &f.JudgeReason, &proof, &f.RepeatOf, &f.ScanPRID, &f.CommentID,
			&reported, &created); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		if f.Evidence, err = parseList("evidence", evidence); err != nil {
			return nil, err
		}
		if f.EvidenceHashes, err = parseList("evidence_hashes", hashes); err != nil {
			return nil, err
		}
		if f.Related, err = parseList("related", related); err != nil {
			return nil, err
		}
		if f.Proof, err = parseList("proof", proof); err != nil {
			return nil, err
		}
		if f.ReportedAt, err = parseTimePtr("reported_at", reported); err != nil {
			return nil, err
		}
		if f.CreatedAt, err = parseTime("created_at", created); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// FileMutes lists the mutes of one file of a team's repo, oldest first.
func FileMutes(ctx context.Context, q Querier, team, project, repo, file string) ([]Mute, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id, comment_id,
		       muted_by, created_at
		FROM mutes
		WHERE team_slug = ? AND project_key = ? AND repo_slug = ? AND file = ?
		ORDER BY id`, team, project, repo, file)
	if err != nil {
		return nil, fmt.Errorf("list mutes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Mute
	for rows.Next() {
		var m Mute
		var hashes, created string
		if err := rows.Scan(&m.ID, &m.TeamSlug, &m.Project, &m.Repo, &m.File, &hashes, &m.FindingID, &m.PRID,
			&m.CommentID, &m.MutedBy, &created); err != nil {
			return nil, fmt.Errorf("scan mute: %w", err)
		}
		if m.EvidenceHashes, err = parseList("evidence_hashes", hashes); err != nil {
			return nil, err
		}
		if m.CreatedAt, err = parseTime("created_at", created); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// KnownFindings are the findings as scan.MatchKnown compares them.
func KnownFindings(fs []Finding) []scan.Known {
	out := make([]scan.Known, 0, len(fs))
	for _, f := range fs {
		out = append(out, scan.Known{ID: f.ID, File: f.File, Hashes: f.EvidenceHashes})
	}
	return out
}

// KnownMutes are the mutes as scan.MatchKnown compares them; ID is the
// mute's.
func KnownMutes(ms []Mute) []scan.Known {
	out := make([]scan.Known, 0, len(ms))
	for _, m := range ms {
		out = append(out, scan.Known{ID: m.ID, File: m.File, Hashes: m.EvidenceHashes})
	}
	return out
}

// inTx runs fn in a transaction, committed when fn returns nil.
func inTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}
