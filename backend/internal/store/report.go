package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Two id spaces meet here: a prs row's own id (PR.ID, findings.scan_pr_id;
// parameters named prRowID) and the forge's PR id (PR.PRID, mutes.pr_id,
// notices.pr_id; parameters named forgePRID).

// NewPR is a report PR to open: the repo, the branch it comes from
// (maloney/security-scan-<day>) and the commit the branch is cut at.
type NewPR struct {
	TeamSlug string
	Project  string
	Repo     string
	Branch   string
	CommitID string
}

// ErrLivePR is a second live (opening or open) report PR in one repo.
var ErrLivePR = errors.New("the repo already has a live report PR")

// prStates are the states SetPRState may set.
var prStates = []string{PROpen, PRDeclined, PRMerged, PRDeleted}

// InsertPR writes the report PR's row in state opening, before the forge is
// asked, and returns its row id; ErrLivePR when the repo has a live one.
func InsertPR(ctx context.Context, db *sql.DB, p NewPR, now time.Time) (int64, error) {
	var id int64
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		if err := noLivePR(ctx, tx, p.TeamSlug, p.Project, p.Repo, 0); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO prs (team_slug, project_key, repo_slug, branch, commit_id, state, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, p.TeamSlug, p.Project, p.Repo, p.Branch, p.CommitID, PROpening, formatTime(now))
		if err != nil {
			return fmt.Errorf("insert pr: %w", err)
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		return insertPREvent(ctx, tx, id, PROpening, now)
	})
	return id, err
}

// insertPREvent records that the PR row moved to state at now, in the
// transaction that moved it.
func insertPREvent(ctx context.Context, q Querier, prRowID int64, state string, now time.Time) error {
	return execOne(ctx, q, fmt.Sprintf("insert event of pr row %d", prRowID), `
		INSERT INTO pr_events (pr_row_id, team_slug, project_key, repo_slug, state, created_at)
		SELECT id, team_slug, project_key, repo_slug, ?, ? FROM prs WHERE id = ?`, state, formatTime(now), prRowID)
}

// noLivePR is ErrLivePR when the repo has a live PR row other than except.
func noLivePR(ctx context.Context, tx *sql.Tx, team, project, repo string, except int64) error {
	var n int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM prs
		WHERE team_slug = ? AND project_key = ? AND repo_slug = ? AND state IN (?, ?) AND id <> ?`,
		team, project, repo, PROpening, PROpen, except).Scan(&n); err != nil {
		return fmt.Errorf("check live pr: %w", err)
	}
	if n > 0 {
		return ErrLivePR
	}
	return nil
}

// SetPROpened records the forge's id of the PR the opening row became and
// moves it to open, with its event at now. ErrNotFound when the row is not
// opening.
func SetPROpened(ctx context.Context, db *sql.DB, prRowID int64, forgePRID int, now time.Time) error {
	return inTx(ctx, db, func(tx *sql.Tx) error {
		if err := execOne(ctx, tx, fmt.Sprintf("open pr row %d", prRowID),
			`UPDATE prs SET pr_id = ?, state = ? WHERE id = ? AND state = ?`, forgePRID, PROpen, prRowID, PROpening); err != nil {
			return err
		}
		return insertPREvent(ctx, tx, prRowID, PROpen, now)
	})
}

// SetPRState moves a PR row to state: PRDeclined, PRMerged or PRDeleted
// close it (closed_at = now; PRDeleted also clears a stuck opening row),
// PROpen reopens a closed one (a forge reopens declined PRs), ErrLivePR
// when the repo has another live one by then. A row already in state gets no
// second event.
func SetPRState(ctx context.Context, db *sql.DB, prRowID int64, state string, now time.Time) error {
	if !slices.Contains(prStates, state) {
		return fmt.Errorf("pr row %d: state %q is not one to set", prRowID, state)
	}
	what := fmt.Sprintf("close pr row %d", prRowID)
	if state == PROpen {
		what = fmt.Sprintf("reopen pr row %d", prRowID)
	}
	return inTx(ctx, db, func(tx *sql.Tx) error {
		p, err := getPR(ctx, tx, prSelect+` WHERE id = ?`, prRowID)
		if err != nil {
			return err
		}
		if p == nil {
			return fmt.Errorf("%s: %w", what, ErrNotFound)
		}
		if state == PROpen {
			if err := noLivePR(ctx, tx, p.TeamSlug, p.Project, p.Repo, prRowID); err != nil {
				return err
			}
			err = execOne(ctx, tx, what,
				`UPDATE prs SET state = ?, closed_at = NULL WHERE id = ? AND pr_id IS NOT NULL`, PROpen, prRowID)
		} else {
			err = execOne(ctx, tx, what,
				`UPDATE prs SET state = ?, closed_at = ? WHERE id = ?`, state, formatTime(now), prRowID)
		}
		if err != nil || p.State == state {
			return err
		}
		return insertPREvent(ctx, tx, prRowID, state, now)
	})
}

// prSelect is the SELECT getPR scans; callers add WHERE/ORDER.
const prSelect = `
	SELECT id, team_slug, project_key, repo_slug, branch, commit_id, pr_id, state, created_at, closed_at FROM prs`

func getPR(ctx context.Context, q Querier, query string, args ...any) (*PR, error) {
	var p PR
	var created string
	var closed *string
	err := q.QueryRowContext(ctx, query, args...).Scan(&p.ID, &p.TeamSlug, &p.Project, &p.Repo, &p.Branch,
		&p.CommitID, &p.PRID, &p.State, &created, &closed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get pr: %w", err)
	}
	if p.CreatedAt, err = parseTime("created_at", created); err != nil {
		return nil, err
	}
	if p.ClosedAt, err = parseTimePtr("closed_at", closed); err != nil {
		return nil, err
	}
	return &p, nil
}

// LivePR is the repo's opening or open report PR, nil when it has none:
// the PR a running scan reports into, and the reason to skip the repo for a
// new scan.
func LivePR(ctx context.Context, q Querier, team, project, repo string) (*PR, error) {
	return getPR(ctx, q, prSelect+` WHERE team_slug = ? AND project_key = ? AND repo_slug = ? AND state IN (?, ?)`,
		team, project, repo, PROpening, PROpen)
}

// PRByForgeID is the repo's PR row the forge knows as forgePRID,
// nil when it is none of ours.
func PRByForgeID(ctx context.Context, q Querier, team, project, repo string, forgePRID int) (*PR, error) {
	return getPR(ctx, q, prSelect+` WHERE team_slug = ? AND project_key = ? AND repo_slug = ? AND pr_id = ?
		ORDER BY id DESC LIMIT 1`, team, project, repo, forgePRID)
}

// MarkReported links a finding to the PR row and the forge's comment it
// was posted as, reported_at = now. A finding reported in a PR that closed
// is relinked to the new one. ErrNotFound for a missing finding.
func MarkReported(ctx context.Context, q Querier, findingID, prRowID, commentID int64, now time.Time) error {
	return execOne(ctx, q, fmt.Sprintf("mark finding %d reported", findingID),
		`UPDATE findings SET scan_pr_id = ?, comment_id = ?, reported_at = ? WHERE id = ?`,
		prRowID, commentID, formatTime(now), findingID)
}

// MaxCommentFailures is the refusals of a finding's comment (FailComment)
// after which the finding is given up: the forge refuses that comment every
// time, and each retry would open a PR holding only it, empty.
const MaxCommentFailures = 3

// FailComment counts one refusal of the finding's comment and returns the
// refusals now. ErrNotFound for a missing finding.
func FailComment(ctx context.Context, q Querier, findingID int64) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `
		UPDATE findings SET comment_failures = comment_failures + 1 WHERE id = ? RETURNING comment_failures`,
		findingID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("fail comment of finding %d: %w", findingID, ErrNotFound)
	}
	if err != nil {
		return 0, fmt.Errorf("fail comment of finding %d: %w", findingID, err)
	}
	return n, nil
}

// UnreportedCritical are the repo's critical flaws to post, whichever scan
// found them, one row each, oldest row first. A flaw is a judged critical row
// with the repeats that name it (AnswerMarks.RepeatOf); it is to post while
// it is
//   - open: no scan found it fixed (resolved_at);
//   - in no live report PR, neither the judged row nor a repeat of it: never
//     reported, or reported in a PR that closed since (declining mutes
//     nothing);
//   - not muted: no mute of the repo shares a line with any of its rows;
//   - not given up (MaxCommentFailures);
//   - not posted before by a scan at commit, that of the scan now reporting
//     (flawPostedAt): a team that declined the PR gets the same comments again
//     when its code moved on, not when another scan of the same code ends.
//
// The row returned is the flaw as it was last seen: the first repeat of the
// newest later scan that found it again, else the judged row itself. Its line
// and evidence are those of that row's scan (ScanID), so a link goes to that
// scan's commit. The comment, its refusals and a mute belong to that row: a
// given-up one takes the flaw's turn with it, as a sibling repeat would be
// refused the same way, until a later scan's repeat, with a count of its own,
// takes its place.
//
// The patch proposal is the judged row's, asked for once: a repeat carries it
// when its file is the same blob (FileOID), where the lines it replaces are the
// same at the repeat's commit, which its comment names. Else it has none.
func UnreportedCritical(ctx context.Context, q Querier, team, project, repo, commit string) ([]Finding, error) {
	fs, err := queryFindings(ctx, q, findingSelect+`
		WHERE f.comment_failures < ?7 AND f.id IN (
		    SELECT `+flawSeen+` FROM findings o
		    WHERE o.team_slug = ?1 AND o.project_key = ?2 AND o.repo_slug = ?3 AND o.status = ?4 AND o.resolved_at IS NULL
		      AND NOT EXISTS (
		          SELECT 1 FROM findings x JOIN prs p ON p.id = x.scan_pr_id
		          WHERE `+flawRows+` AND p.state IN (?5, ?6))
		      AND NOT EXISTS (`+flawMutes+`)
		      AND (`+flawPostedAt+`) IS NOT ?9)
		ORDER BY f.id`, team, project, repo, FindingCritical, PROpening, PROpen, MaxCommentFailures, ScanCompleted, commit)
	if err != nil {
		return nil, err
	}
	return fs, carryFixes(ctx, q, fs)
}

// carryFixes fills the fix fields of the repeats among fs from the judged row
// they name, as UnreportedCritical says.
func carryFixes(ctx context.Context, q Querier, fs []Finding) error {
	var ids []int64
	for _, f := range fs {
		if f.RepeatOf != nil {
			ids = append(ids, *f.RepeatOf)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	judged, err := queryFindings(ctx, q, findingSelect+` WHERE f.id IN (SELECT value FROM json_each(?))`, idList(ids))
	if err != nil {
		return err
	}
	byID := map[int64]Finding{}
	for _, j := range judged {
		byID[j.ID] = j
	}
	for i := range fs {
		f := &fs[i]
		if f.RepeatOf == nil || f.FileOID == nil {
			continue
		}
		if j := byID[*f.RepeatOf]; j.FileOID != nil && *j.FileOID == *f.FileOID {
			f.FixStatus, f.FixReason, f.FixLine, f.FixEndLine = j.FixStatus, j.FixReason, j.FixLine, j.FixEndLine
			f.FixReplacement, f.FixHint = j.FixReplacement, j.FixHint
		}
	}
	return nil
}

// flawPostedAt selects the commit of the scan whose report last posted the flaw
// o stands for, no row when none did. It is the repo's newest scan completed by
// then: a scan is reported right after it completed or, on a retry, as the
// repo's newest completed one (UnreportedScans). The PR's own commit is not it:
// the branch is cut at the head, which may have moved past the scan's.
const flawPostedAt = `
	SELECT s.commit_id FROM scans s
	WHERE s.team_slug = o.team_slug AND s.project_key = o.project_key AND s.repo_slug = o.repo_slug AND s.status = ?8
	  AND s.finished_at <= (SELECT max(x.reported_at) FROM findings x WHERE ` + flawRows + `)
	ORDER BY s.id DESC LIMIT 1`

// flawSeen is the id of the flaw's row as it was last seen: the first repeat
// of the newest later scan that found the judged row o again, else o.
const flawSeen = `coalesce(
	(SELECT r.id FROM findings r WHERE r.repeat_of = o.id AND r.scan_id <> o.scan_id
	 ORDER BY r.scan_id DESC, r.id LIMIT 1), o.id)`

// flawRows keeps, as x, the rows of the flaw the judged row o stands for: o
// and the repeats naming it.
const flawRows = `(x.id = o.id OR x.repeat_of = o.id)`

// flawMutes selects the ids of the mutes that silence the flaw o stands for:
// a mute of its file sharing a line with any of its rows, as a new finding is
// matched (scan.MatchKnown). A reply mutes the row its comment was posted
// for, which may be a repeat: o then keeps its verdict.
const flawMutes = `
	SELECT m.id FROM mutes m
	WHERE m.team_slug = o.team_slug AND m.project_key = o.project_key AND m.repo_slug = o.repo_slug AND m.file = o.file
	  AND EXISTS (
	      SELECT 1 FROM findings x, json_each(x.evidence_hashes) a, json_each(m.evidence_hashes) b
	      WHERE ` + flawRows + ` AND a.value = b.value)`

// PRFindings are the findings linked to the PR row, oldest first: what the
// PR already holds (KnownFindings, so a new finding overlapping one is not
// posted twice).
func PRFindings(ctx context.Context, q Querier, prRowID int64) ([]Finding, error) {
	return queryFindings(ctx, q, findingSelect+` WHERE f.scan_pr_id = ? ORDER BY f.id`, prRowID)
}

// FindingsByComment are the findings comment commentID stands for in the
// repo's PR the forge knows as forgePRID, oldest first, none when that
// comment holds none of ours (the webhook's lookup of a reply's parent).
// More than one when the report linked a finding overlapping a posted one to
// that comment instead of posting it again.
func FindingsByComment(ctx context.Context, q Querier, team, project, repo string, forgePRID int, commentID int64) ([]Finding, error) {
	return queryFindings(ctx, q, findingSelect+`
		JOIN prs p ON p.id = f.scan_pr_id
		WHERE p.team_slug = ? AND p.project_key = ? AND p.repo_slug = ? AND p.pr_id = ? AND f.comment_id = ?
		ORDER BY f.id`, team, project, repo, forgePRID, commentID)
}

// InsertMutes mutes every finding in findingIDs as InsertMute does, all in
// one transaction: a reply under a comment silences every finding the
// comment stands for, each with a mute on its own evidence hashes. Returns
// the findings newly muted, in findingIDs' order; a redelivery returns none.
// ErrNotFound, and nothing written, when one is missing.
func InsertMutes(ctx context.Context, db *sql.DB, findingIDs []int64, forgePRID int, replyID int64, mutedBy, kind, reason string,
	now time.Time) ([]int64, error) {
	created := []int64{}
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		created = created[:0]
		for _, id := range findingIDs {
			ok, err := insertMute(ctx, tx, id, forgePRID, replyID, mutedBy, kind, reason, now)
			if err != nil {
				return err
			}
			if ok {
				created = append(created, id)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// insertMute writes the finding's mutes row and sets it muted, true when it
// was not muted before. ErrNotFound for a missing finding; an accepted risk
// without a reason is refused.
func insertMute(ctx context.Context, tx *sql.Tx, findingID int64, forgePRID int, replyID int64, mutedBy, kind, reason string,
	now time.Time) (bool, error) {
	if kind == MuteAcceptedRisk && reason == "" {
		return false, fmt.Errorf("mute finding %d: an accepted risk needs a reason", findingID)
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id,
		       comment_id, muted_by, kind, reason, created_at)
		SELECT team_slug, project_key, repo_slug, file, evidence_hashes, id, ?, ?, ?, ?, ?, ?
		FROM findings WHERE id = ?
		ON CONFLICT (finding_id) DO NOTHING`, forgePRID, replyID, mutedBy, kind, nonEmpty(reason), formatTime(now), findingID)
	if err != nil {
		return false, fmt.Errorf("insert mute: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE id = ?`, findingID).Scan(&exists); err != nil {
			return false, fmt.Errorf("check finding: %w", err)
		}
		if exists == 0 {
			return false, fmt.Errorf("mute finding %d: %w", findingID, ErrNotFound)
		}
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status = ? WHERE id = ?`, FindingMuted, findingID); err != nil {
		return false, fmt.Errorf("mute finding %d: %w", findingID, err)
	}
	return true, nil
}

// InsertMute mutes the finding, in one transaction: a mutes row carrying
// the finding's repo, file and evidence hashes (what later findings are
// matched on), and the finding's status set to muted. forgePRID is the
// PR, replyID the reply that muted it, mutedBy the replier's user slug,
// kind MuteFalsePositive or MuteAcceptedRisk, reason what the reply gave as
// one, "" for none, which an accepted risk may not. Idempotent for a
// redelivered webhook: a finding muted already returns its first mute and
// created false, whatever kind the later reply is. ErrNotFound for a missing
// finding.
func InsertMute(ctx context.Context, db *sql.DB, findingID int64, forgePRID int, replyID int64, mutedBy, kind, reason string,
	now time.Time) (Mute, bool, error) {
	var created bool
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		var err error
		created, err = insertMute(ctx, tx, findingID, forgePRID, replyID, mutedBy, kind, reason, now)
		return err
	})
	if err != nil {
		return Mute{}, false, err
	}
	ms, err := queryMutes(ctx, db, muteSelect+` WHERE finding_id = ?`, findingID)
	if err != nil {
		return Mute{}, false, err
	}
	if len(ms) == 0 {
		return Mute{}, false, fmt.Errorf("mute finding %d: %w", findingID, ErrNotFound)
	}
	return ms[0], created, nil
}

// RecordNotice claims the bot's one answer in a comment thread (rootCommentID
// on the forge's PR forgePRID): true for the caller that should post it,
// false when it was claimed before. Claim, then post; a post that fails
// gives the claim back with DeleteNotice, so the next delivery retries.
func RecordNotice(ctx context.Context, q Querier, team, project, repo string, forgePRID int, rootCommentID int64, now time.Time) (bool, error) {
	res, err := q.ExecContext(ctx, `
		INSERT INTO notices (team_slug, project_key, repo_slug, pr_id, root_comment_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, team, project, repo, forgePRID, rootCommentID, formatTime(now))
	if err != nil {
		return false, fmt.Errorf("record notice: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// DeleteNotice gives a thread's notice claim back (its post failed).
func DeleteNotice(ctx context.Context, q Querier, team, project, repo string, forgePRID int, rootCommentID int64) error {
	if _, err := q.ExecContext(ctx, `
		DELETE FROM notices WHERE team_slug = ? AND project_key = ? AND repo_slug = ? AND pr_id = ? AND root_comment_id = ?`,
		team, project, repo, forgePRID, rootCommentID); err != nil {
		return fmt.Errorf("delete notice: %w", err)
	}
	return nil
}
