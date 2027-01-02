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
	// FileOIDs are the git blob ids of the files the answer was shown, by
	// path (Finding.FileOID).
	FileOIDs map[string]string
}

// AnswerIDs are the row ids InsertAnswer wrote, in the answer's order.
// Kept holds every kept finding's row, the ones stored muted or as a repeat
// of an earlier row (AnswerMarks) included.
type AnswerIDs struct {
	Kept    []int64
	Repeats []int64
	Dropped []int64
	// Reopened are the resolved rows a kept finding was marked a repeat of:
	// found again, so open again.
	Reopened []int64
}

// AnswerMarks are what the caller matched among an answer's kept findings
// before storing it (scan.MatchKnown against RepoMutes, and against earlier
// rows from FileFindings): Muted are indexes into Answer.Kept stored with
// status muted; RepeatOf maps an index into Answer.Kept to the earlier
// judged row whose verdict it inherits, stored with status repeat; that row
// is open again when it was resolved (AnswerIDs.Reopened). Name the
// judged row itself, never another repeat: what follows it
// (UnreportedCritical) follows one step. An index in both, or out of range, is an error. Every other kept
// finding is stored unjudged.
type AnswerMarks struct {
	Muted    []int
	RepeatOf map[int]int64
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

// ScanFindingOf is a stored finding as the scan package reads it: the
// model's fields, without the row's identity or verdict.
func ScanFindingOf(f Finding) scan.Finding {
	return scan.Finding{
		File:        f.File,
		Line:        f.Line,
		EndLine:     f.EndLine,
		Category:    f.Category,
		Headline:    f.Headline,
		Explanation: f.Explanation,
		Attack:      f.Attack,
		Evidence:    f.Evidence,
		Related:     f.Related,
	}
}

// CandidatesOf are rows as judge candidates, ids 1..n in rows' order, and
// the row id behind each candidate id (for VerdictsOf / CommitJudgeRun).
func CandidatesOf(rows []Finding) ([]scan.Candidate, map[int]int64) {
	cands := make([]scan.Candidate, 0, len(rows))
	rowOf := make(map[int]int64, len(rows))
	for i, r := range rows {
		cands = append(cands, scan.Candidate{ID: i + 1, Finding: ScanFindingOf(r)})
		rowOf[i+1] = r.ID
	}
	return cands, rowOf
}

// InsertAnswer stores one scan answer in one transaction: the kept findings
// unjudged, each repeat with repeat_of naming its kept row, each drop with
// its reason. A dropped finding is stored as the model sent it, has_secret
// set when its texts were what carried a secret.
func InsertAnswer(ctx context.Context, db *sql.DB, site FindingSite, ans scan.Answer) (AnswerIDs, error) {
	var ids AnswerIDs
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		var err error
		ids, err = insertAnswer(ctx, tx, site, ans, AnswerMarks{})
		return err
	})
	if err != nil {
		return AnswerIDs{}, err
	}
	return ids, nil
}

func insertAnswer(ctx context.Context, q Querier, site FindingSite, ans scan.Answer, marks AnswerMarks) (AnswerIDs, error) {
	var ids AnswerIDs
	muted := map[int]bool{}
	for _, i := range marks.Muted {
		if i < 0 || i >= len(ans.Kept) {
			return AnswerIDs{}, fmt.Errorf("muted kept finding %d: the answer keeps %d", i, len(ans.Kept))
		}
		muted[i] = true
	}
	for i := range marks.RepeatOf {
		if i < 0 || i >= len(ans.Kept) || muted[i] {
			return AnswerIDs{}, fmt.Errorf("repeat mark on kept finding %d: out of range or muted too", i)
		}
	}
	for i, f := range ans.Kept {
		row := FindingOf(site, f, FindingUnjudged)
		row.FileOID = nonEmpty(site.FileOIDs[f.File])
		switch of, repeat := marks.RepeatOf[i]; {
		case muted[i]:
			row.Status = FindingMuted
		case repeat:
			row.Status, row.RepeatOf = FindingRepeat, &of
		}
		id, err := insertFinding(ctx, q, row)
		if err != nil {
			return AnswerIDs{}, err
		}
		ids.Kept = append(ids.Kept, id)
		if row.RepeatOf == nil {
			continue
		}
		reopened, err := reopen(ctx, q, *row.RepeatOf)
		if err != nil {
			return AnswerIDs{}, err
		}
		if reopened {
			ids.Reopened = append(ids.Reopened, *row.RepeatOf)
		}
	}
	for _, r := range ans.Repeats {
		if r.Of < 0 || r.Of >= len(ids.Kept) {
			return AnswerIDs{}, fmt.Errorf("repeat of kept finding %d: the answer keeps %d", r.Of, len(ids.Kept))
		}
		row := FindingOf(site, r.Finding, FindingRepeat)
		row.RepeatOf, row.FileOID = &ids.Kept[r.Of], nonEmpty(site.FileOIDs[r.Finding.File])
		id, err := insertFinding(ctx, q, row)
		if err != nil {
			return AnswerIDs{}, err
		}
		ids.Repeats = append(ids.Repeats, id)
	}
	for _, d := range ans.Dropped {
		row := FindingOf(site, d.Finding, FindingDroppedValidation)
		row.DropReason = &d.Reason
		// Its headline, explanation or attack carry the secret-like text.
		row.HasSecret = row.HasSecret || d.Reason == scan.DropSecretInText
		id, err := insertFinding(ctx, q, row)
		if err != nil {
			return AnswerIDs{}, err
		}
		ids.Dropped = append(ids.Dropped, id)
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
	res, err := q.ExecContext(ctx, `
		INSERT INTO findings (scan_id, team_slug, project_key, repo_slug, day, file, line, end_line,
		       category, headline, explanation, attack, evidence, evidence_hashes, related, fingerprint, has_secret, status,
		       drop_reason, judge_reason, proof, repeat_of, scan_pr_id, comment_id, reported_at, file_oid)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ScanID, f.TeamSlug, f.Project, f.Repo, f.Day, f.File, f.Line, f.EndLine,
		f.Category, f.Headline, f.Explanation, f.Attack, evidence, hashes, related, f.Fingerprint, f.HasSecret, f.Status,
		f.DropReason, f.JudgeReason, proof, f.RepeatOf, f.ScanPRID, f.CommentID, formatTimePtr(f.ReportedAt),
		f.FileOID)
	if err != nil {
		return 0, fmt.Errorf("insert finding: %w", err)
	}
	return res.LastInsertId()
}

// findingSelect is the SELECT readFindings scans; callers add FROM's
// WHERE/ORDER. The table is aliased f.
const findingSelect = `
	SELECT f.id, f.scan_id, f.team_slug, f.project_key, f.repo_slug, f.day, f.file, f.line, f.end_line,
	       f.category, f.headline, f.explanation, f.attack, f.evidence, f.evidence_hashes, f.related, f.fingerprint,
	       f.has_secret, f.status, f.drop_reason, f.judge_reason, f.proof, f.repeat_of, f.scan_pr_id, f.comment_id,
	       f.reported_at, f.comment_failures, f.file_oid, f.resolved_at, f.resolved_scan_id, f.resolved_reason,
	       f.fix_status, f.fix_reason, coalesce(f.fix_line, 0), coalesce(f.fix_end_line, 0),
	       coalesce(f.fix_replacement, ''), coalesce(f.fix_hint, ''), f.created_at
	FROM findings f`

// statusFilter keeps rows whose status is in the JSON array argument
// statusArg makes; an empty array keeps every row.
const statusFilter = `(? = '[]' OR f.status IN (SELECT value FROM json_each(?)))`

// statusArgs are statusFilter's two arguments.
func statusArgs(statuses []string) ([]any, error) {
	list, err := jsonList(statuses)
	if err != nil {
		return nil, err
	}
	return []any{list, list}, nil
}

// readFindings reads findingSelect's rows.
func readFindings(rows *sql.Rows) ([]Finding, error) {
	defer func() { _ = rows.Close() }()
	var out []Finding
	for rows.Next() {
		var f Finding
		var evidence, hashes, related, proof, created string
		var reported, resolved *string
		if err := rows.Scan(&f.ID, &f.ScanID, &f.TeamSlug, &f.Project, &f.Repo, &f.Day, &f.File, &f.Line, &f.EndLine,
			&f.Category, &f.Headline, &f.Explanation, &f.Attack, &evidence, &hashes, &related, &f.Fingerprint, &f.HasSecret,
			&f.Status, &f.DropReason, &f.JudgeReason, &proof, &f.RepeatOf, &f.ScanPRID, &f.CommentID,
			&reported, &f.CommentFailures, &f.FileOID, &resolved, &f.ResolvedScanID, &f.ResolvedReason,
			&f.FixStatus, &f.FixReason, &f.FixLine, &f.FixEndLine, &f.FixReplacement, &f.FixHint, &created); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		var err error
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
		if f.ResolvedAt, err = parseTimePtr("resolved_at", resolved); err != nil {
			return nil, err
		}
		if f.CreatedAt, err = parseTime("created_at", created); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// queryFindings runs query, findingSelect with its WHERE, and reads the rows.
func queryFindings(ctx context.Context, q Querier, query string, args ...any) ([]Finding, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	return readFindings(rows)
}

// FileFindings lists the findings stored for one file of a team's repo,
// oldest first; with statuses only those, without every one. The caller
// picks the judged ones, the reported ones, and compares their
// EvidenceHashes (KnownFindings).
func FileFindings(ctx context.Context, q Querier, team, project, repo, file string, statuses ...string) ([]Finding, error) {
	sargs, err := statusArgs(statuses)
	if err != nil {
		return nil, err
	}
	return queryFindings(ctx, q, findingSelect+`
		WHERE f.team_slug = ? AND f.project_key = ? AND f.repo_slug = ? AND f.file = ? AND `+statusFilter+`
		ORDER BY f.id`, append([]any{team, project, repo, file}, sargs...)...)
}

// ScanFindings lists a scan's findings, oldest first; with statuses only
// those (ScanFindings(ctx, q, id, FindingUnjudged) are the judge's next
// candidates, CandidatesOf).
func ScanFindings(ctx context.Context, q Querier, scanID int64, statuses ...string) ([]Finding, error) {
	sargs, err := statusArgs(statuses)
	if err != nil {
		return nil, err
	}
	return queryFindings(ctx, q, findingSelect+` WHERE f.scan_id = ? AND `+statusFilter+` ORDER BY f.id`,
		append([]any{scanID}, sargs...)...)
}

// FixCandidates are the scan's critical findings no fix was asked for yet,
// oldest first. Those that get none for a secret are among them: that is
// scan.FixWithheld's to say, not has_secret's, which is made for masking.
func FixCandidates(ctx context.Context, q Querier, scanID int64) ([]Finding, error) {
	return queryFindings(ctx, q, findingSelect+`
		WHERE f.scan_id = ? AND f.status = ? AND f.fix_status IS NULL
		ORDER BY f.id`, scanID, FindingCritical)
}

// FixCalls counts the scan's fix calls, whatever their outcome (held against
// MaxFixCalls).
func FixCalls(ctx context.Context, q Querier, scanID int64) (int, error) {
	var n int
	// The repo and the scan's time besides the scan id: a purge frees the ids
	// of a repo's scans for reuse and keeps its calls (RepoCosts).
	if err := q.QueryRowContext(ctx, `
		SELECT count(*) FROM scans s JOIN calls c
		  ON c.scan_id = s.id AND c.team_slug = s.team_slug AND c.project_key = s.project_key
		     AND c.repo_slug = s.repo_slug AND c.created_at >= s.started_at
		WHERE s.id = ? AND c.kind = ?`, scanID, CallFix).Scan(&n); err != nil {
		return 0, fmt.Errorf("count fix calls: %w", err)
	}
	return n, nil
}

// fixOpen keeps the row of a finding a fix was asked for: still the critical
// one of that scan, without a fix status. Not the id alone: a purge frees it
// for reuse, and a proposal must not land on another team's finding. Its
// arguments are fixOpenArgs'.
const fixOpen = `scan_id = ? AND team_slug = ? AND project_key = ? AND repo_slug = ? AND status = ? AND fix_status IS NULL`

func fixOpenArgs(scanID *int64, team, project, repo string) []any {
	return []any{scanID, team, project, repo, FindingCritical}
}

// CommitFix stores a fix call and what it came to for the finding, one of the
// call's scan, in one transaction. ErrNotFound when there is no such finding
// any more, or it has a fix status already: the call, made and paid for, is
// recorded all the same.
func CommitFix(ctx context.Context, db *sql.DB, call Call, findingID int64, fix FindingFix) error {
	what := fmt.Sprintf("fix of finding %d", findingID)
	var n int64
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		if _, err := InsertCall(ctx, tx, call); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE findings SET fix_status = ?, fix_reason = nullif(?, ''), fix_line = nullif(?, 0),
			       fix_end_line = nullif(?, 0), fix_replacement = nullif(?, ''), fix_hint = nullif(?, '')
			WHERE id = ? AND `+fixOpen,
			append([]any{fix.Status, fix.Reason, fix.Line, fix.EndLine, fix.Replacement, fix.Hint, findingID},
				fixOpenArgs(call.ScanID, call.TeamSlug, call.Project, call.Repo)...)...)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		n, err = res.RowsAffected()
		return err
	})
	if err == nil && n == 0 {
		return fmt.Errorf("%s: %w", what, ErrNotFound)
	}
	return err
}

// SkipFix records that no fix is asked for the findings of site's scan and why
// (FixReasonLimit, FixReasonDayCost, FixReasonModelUnavailable). One that has a
// fix status keeps it.
func SkipFix(ctx context.Context, q Querier, site CallSite, findingIDs []int64, reason string) error {
	if _, err := q.ExecContext(ctx, `
		UPDATE findings SET fix_status = ?, fix_reason = ?
		WHERE id IN (SELECT value FROM json_each(?)) AND `+fixOpen,
		append([]any{FixSkipped, reason, idList(findingIDs)},
			fixOpenArgs(site.ScanID, site.TeamSlug, site.Project, site.Repo)...)...); err != nil {
		return fmt.Errorf("skip fixes: %w", err)
	}
	return nil
}

// MarkFixRejected records that the forge refused the comment that carried the
// finding's proposal, which itself is kept. On a repeat's comment that is the
// proposal of the row it repeats (UnreportedCritical), which is marked then.
// ErrNotFound for a missing finding.
func MarkFixRejected(ctx context.Context, q Querier, findingID int64) error {
	return execOne(ctx, q, fmt.Sprintf("mark fix of finding %d rejected", findingID),
		`UPDATE findings SET fix_reason = ? WHERE id = (
			SELECT CASE WHEN f.fix_status IS NULL THEN coalesce(f.repeat_of, f.id) ELSE f.id END
			FROM findings f WHERE f.id = ?)`, FixReasonCommentRejected, findingID)
}

// muteSelect is the SELECT queryMutes scans; callers add WHERE/ORDER.
const muteSelect = `
	SELECT id, team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id, comment_id,
	       muted_by, reason, kind, created_at
	FROM mutes`

// FileMutes lists the mutes of one file of a team's repo, oldest first.
func FileMutes(ctx context.Context, q Querier, team, project, repo, file string) ([]Mute, error) {
	return queryMutes(ctx, q, muteSelect+` WHERE team_slug = ? AND project_key = ? AND repo_slug = ? AND file = ? ORDER BY id`,
		team, project, repo, file)
}

// RepoMutes lists every mute of a team's repo, oldest first: one read for
// all files of a chunk (KnownMutes, scan.MatchKnown).
func RepoMutes(ctx context.Context, q Querier, team, project, repo string) ([]Mute, error) {
	return queryMutes(ctx, q, muteSelect+` WHERE team_slug = ? AND project_key = ? AND repo_slug = ? ORDER BY id`,
		team, project, repo)
}

// queryMutes runs query, muteSelect with its WHERE, and reads the rows.
func queryMutes(ctx context.Context, q Querier, query string, args ...any) ([]Mute, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list mutes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Mute
	for rows.Next() {
		var m Mute
		var hashes, created string
		if err := rows.Scan(&m.ID, &m.TeamSlug, &m.Project, &m.Repo, &m.File, &hashes, &m.FindingID, &m.PRID,
			&m.CommentID, &m.MutedBy, &m.Reason, &m.Kind, &created); err != nil {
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

// inTx runs fn in a transaction, committed when fn returns nil. The driver
// opens it BEGIN IMMEDIATE (ncruces' default _txlock): the write lock is
// taken up front, so a check and the write it guards see the same table.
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
