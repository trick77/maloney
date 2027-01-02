package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// RepoRef names one repo of a team: the project key and the repo slug.
type RepoRef struct {
	Project string
	Repo    string
}

// NewScan is a scan row to start: the repo, the branch and head commit it
// scans, the hash of the files it is to read in their order and their number.
type NewScan struct {
	TeamSlug   string
	Project    string
	Repo       string
	Branch     string
	CommitID   string
	OrderHash  string
	FilesTotal int
	// FilesUnchanged are the repo's files left out, read before.
	FilesUnchanged int
	// FilesClientUnread are the repo's client files no scan reads.
	FilesClientUnread int
	// QuietFiles is Scan.QuietFiles.
	QuietFiles []string
	// Forget are the files whose scanned_files row goes with the scan's start:
	// those it is to read, and those no scan reads any more. From then on the
	// scan's files are the ones without a row and the ones it recorded itself,
	// whatever happens in between.
	Forget []string
	// Profile is the repository profile taken over from an earlier scan
	// (LastProfile), nil for a scan that asks for its own.
	Profile *string
	// TeamNotes: the repo has team notes (scan.NotesPath) at CommitID.
	TeamNotes bool
	// Fixed are the repo's open findings (OpenFindings) CommitID no longer
	// holds: resolved by the scan in the transaction that starts it, so a
	// crash leaves no scan whose commit was never checked.
	Fixed []int64
}

// ErrScanRunning is InsertScan for a team that has a running scan: at most
// one per team. Resume it (RunningScan) or end it (EndScan) first.
var ErrScanRunning = errors.New("the team already has a running scan")

// endStatuses are the statuses EndScan may set.
var endStatuses = []string{ScanCompleted, ScanAbandoned, ScanTooLarge}

// Scan end reasons the runner writes (scans.end_reason has no CHECK).
const (
	// EndHeadMoved: the clone lost the scan's commit (its directory gone)
	// and a fetch brought the branch's new head; ReplaceScan starts over
	// there. A head that moved alone does not end a scan: it finishes at its
	// commit.
	EndHeadMoved = "head_moved"
	// EndTooManyFailures: failed_attempts at the cursor reached the cap.
	EndTooManyFailures = "too_many_failures"
	// EndTooLarge: the repo is over the clone size limit.
	EndTooLarge = "too_large"
	// EndRepoGone: the repo is no longer held or no longer on the forge.
	EndRepoGone = "repo_gone"
	// EndBranchGone: the scanned branch is no longer on the forge.
	EndBranchGone = "branch_gone"
	// EndChunkLimit: a completed scan that reached the per-repo chunk cap
	// (config.Scan.MaxChunksPerRepo) with files left, files_scanned <
	// files_total shows the gap; the repo's next scan reads them.
	EndChunkLimit = "chunk_limit"
)

// InsertScan starts a running scan at cursor 0 (started_at = updated_at =
// now), forgets s.Forget, resolves s.Fixed and returns its id; ErrScanRunning
// when the team has one running.
func InsertScan(ctx context.Context, db *sql.DB, s NewScan, now time.Time) (int64, error) {
	var id int64
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		var err error
		id, err = insertRunning(ctx, tx, s, now)
		return err
	})
	return id, err
}

func insertRunning(ctx context.Context, tx *sql.Tx, s NewScan, now time.Time) (int64, error) {
	var running int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM scans WHERE team_slug = ? AND status = ?`,
		s.TeamSlug, ScanRunning).Scan(&running); err != nil {
		return 0, fmt.Errorf("insert scan: %w", err)
	}
	if running > 0 {
		return 0, ErrScanRunning
	}
	id, err := insertScanRow(ctx, tx, s, ScanRunning, nil, nil, now)
	if err != nil {
		return 0, err
	}
	if err := forgetFiles(ctx, tx, s); err != nil {
		return 0, err
	}
	return id, resolve(ctx, tx, id, s.Fixed, ResolvedGone, now)
}

func insertScanRow(ctx context.Context, q Querier, s NewScan, status string, reason, finished *string, now time.Time) (int64, error) {
	at := formatTime(now)
	quiet, err := quietJSON(s.QuietFiles)
	if err != nil {
		return 0, err
	}
	res, err := q.ExecContext(ctx, `
		INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status, end_reason, order_hash,
		       files_total, files_unchanged, files_client_unread, quiet_files, repo_profile, team_notes, started_at, updated_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.TeamSlug, s.Project, s.Repo, s.Branch, s.CommitID, status, reason, s.OrderHash, s.FilesTotal, s.FilesUnchanged,
		s.FilesClientUnread, quiet, s.Profile, s.TeamNotes, at, at, finished)
	if err != nil {
		return 0, fmt.Errorf("insert scan: %w", err)
	}
	return res.LastInsertId()
}

// InsertTooLargeScan writes a scan of a repo over the clone size limit,
// closed at once: status too_large, end_reason EndTooLarge, finished now.
// It never collides with the running scan. OrderHash and FilesTotal may be
// zero: nothing was read.
func InsertTooLargeScan(ctx context.Context, q Querier, s NewScan, now time.Time) (int64, error) {
	reason, at := EndTooLarge, formatTime(now)
	return insertScanRow(ctx, q, s, ScanTooLarge, &reason, &at, now)
}

// ReplaceScan ends the running scan oldID as abandoned with reason (e.g.
// EndHeadMoved) and starts s in its place, in one transaction. The old
// scan's findings stay with it.
func ReplaceScan(ctx context.Context, db *sql.DB, oldID int64, reason string, s NewScan, now time.Time) (int64, error) {
	var id int64
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		if err := endScan(ctx, tx, oldID, ScanAbandoned, reason, now); err != nil {
			return err
		}
		var err error
		id, err = insertRunning(ctx, tx, s, now)
		return err
	})
	return id, err
}

// EndScan closes a running scan: status ScanCompleted, ScanAbandoned (a
// failed scan: reason says why, e.g. EndTooManyFailures) or ScanTooLarge;
// reason "" stores none. ErrNotFound when the scan is not running.
func EndScan(ctx context.Context, q Querier, scanID int64, status, reason string, now time.Time) error {
	return endScan(ctx, q, scanID, status, reason, now)
}

// CompleteScan is EndScan with ScanCompleted. It resolves nothing: the open
// findings the scan did not find again are settled before it (CommitRecheck),
// while the scan still runs, so a crash in between leaves it to be resumed.
func CompleteScan(ctx context.Context, db *sql.DB, scanID int64, reason string, now time.Time) error {
	return endScan(ctx, db, scanID, ScanCompleted, reason, now)
}

func endScan(ctx context.Context, q Querier, scanID int64, status, reason string, now time.Time) error {
	if !slices.Contains(endStatuses, status) {
		return fmt.Errorf("end scan %d: status %q ends no scan", scanID, status)
	}
	at := formatTime(now)
	return execOne(ctx, q, fmt.Sprintf("end scan %d", scanID), `
		UPDATE scans SET status = ?, end_reason = ?, finished_at = ?, updated_at = ?
		WHERE id = ? AND status = ?`, status, nonEmpty(reason), at, at, scanID, ScanRunning)
}

// ResetCursor restarts a running scan from index 0 at the same commit: the
// recomputed list of its files hashes differently (a release changed the
// ordering rules). File counters, chunks_scanned and failed_attempts restart
// too; the repository profile and the findings stay, and so do the rows of the
// files it read, which are among the list's again.
func ResetCursor(ctx context.Context, q Querier, scanID int64, l ScanList, now time.Time) error {
	quiet, err := quietJSON(l.QuietFiles)
	if err != nil {
		return err
	}
	return execOne(ctx, q, fmt.Sprintf("reset scan %d", scanID), `
		UPDATE scans SET next_index = 0, next_line = 0, order_hash = ?, files_total = ?, files_unchanged = ?, files_client_unread = ?,
		       quiet_files = ?, files_scanned = 0, files_skipped = 0, chunks_scanned = 0, failed_attempts = 0, updated_at = ?
		WHERE id = ? AND status = ?`, l.OrderHash, l.FilesTotal, l.FilesUnchanged, l.FilesClientUnread, quiet,
		formatTime(now), scanID, ScanRunning)
}

// ScanList is the list of files a running scan goes on with; its fields are
// Scan's.
type ScanList struct {
	OrderHash         string
	FilesTotal        int
	FilesUnchanged    int
	FilesClientUnread int
	QuietFiles        []string
}

// quietJSON is scans.quiet_files, NULL for none.
func quietJSON(paths []string) (*string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(paths)
	if err != nil {
		return nil, fmt.Errorf("quiet files: %w", err)
	}
	s := string(b)
	return &s, nil
}

// ChunkWrite is one scanned chunk as CommitChunk commits it: the answer's
// findings (Site carries the scan id), the scan call's row, the matches the
// caller made among the kept findings, and where the cursor goes.
type ChunkWrite struct {
	Site   FindingSite
	Call   Call
	Answer scan.Answer
	Marks  AnswerMarks
	// Next is chunk.Chunk.Next; with Done the cursor goes to the end of the
	// order (next_index = files_total) instead.
	Next chunk.Cursor
	Done bool
	// Scanned and Skipped add to files_scanned and files_skipped
	// (chunk.Chunk.Scanned, len(chunk.Chunk.Skipped)).
	Scanned int
	Skipped int
	// Read are the files the cursor moves past that were read whole
	// (chunk.Chunk.Finished): recorded in scanned_files. A skipped file is
	// none.
	Read []ReadFile
}

// CommitChunk commits one scanned chunk in one transaction: the call row,
// the findings (InsertAnswer with w.Marks), the files read, the cursor, the
// file counters, chunks_scanned + 1, failed_attempts reset to 0, updated_at
// now. The scan must be running (ErrNotFound otherwise), and then nothing is
// written. Ending the scan after its last chunk is EndScan's.
func CommitChunk(ctx context.Context, db *sql.DB, w ChunkWrite, now time.Time) (AnswerIDs, error) {
	var ids AnswerIDs
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		if _, err := InsertCall(ctx, tx, w.Call); err != nil {
			return err
		}
		var err error
		if ids, err = insertAnswer(ctx, tx, w.Site, w.Answer, w.Marks); err != nil {
			return err
		}
		return advance(ctx, tx, w.Site.ScanID, Advance{Next: w.Next, Done: w.Done, Scanned: w.Scanned, Skipped: w.Skipped,
			Read: w.Read}, 1, now)
	})
	if err != nil {
		return AnswerIDs{}, err
	}
	return ids, nil
}

// Advance is a cursor move without a model call: a chunk that held only
// skipped (binary, too large, gone) or empty files. Fields as in ChunkWrite.
type Advance struct {
	Next    chunk.Cursor
	Done    bool
	Scanned int
	Skipped int
	Read    []ReadFile
}

// AdvanceCursor moves a running scan's cursor past files that needed no
// call, adding them to the file counters and recording the read (empty) ones,
// failed_attempts reset to 0 as CommitChunk does. No call row is written.
// ErrNotFound when the scan is not running.
func AdvanceCursor(ctx context.Context, db *sql.DB, scanID int64, a Advance, now time.Time) error {
	return inTx(ctx, db, func(tx *sql.Tx) error { return advance(ctx, tx, scanID, a, 0, now) })
}

// advance moves the cursor and records the files read; chunks adds to
// chunks_scanned (1 for an answered chunk, 0 for one that made no call).
func advance(ctx context.Context, tx *sql.Tx, scanID int64, a Advance, chunks int, now time.Time) error {
	if err := recordRead(ctx, tx, scanID, a.Read, now); err != nil {
		return err
	}
	return execOne(ctx, tx, fmt.Sprintf("advance scan %d", scanID), `
		UPDATE scans SET
		       next_index = CASE WHEN ? THEN files_total ELSE ? END,
		       next_line = CASE WHEN ? THEN 0 ELSE ? END,
		       files_scanned = files_scanned + ?, files_skipped = files_skipped + ?,
		       chunks_scanned = chunks_scanned + ?, failed_attempts = 0, updated_at = ?
		WHERE id = ? AND status = ?`,
		a.Done, a.Next.Index, a.Done, a.Next.Line, a.Scanned, a.Skipped, chunks, formatTime(now), scanID, ScanRunning)
}

// MarkScanReported records that the completed scan's report went through
// (reported_at = now), when ReportSettled says so; the runner no longer
// retries it. ErrNotFound when the scan is not completed.
func MarkScanReported(ctx context.Context, q Querier, scanID int64, now time.Time) error {
	return execOne(ctx, q, fmt.Sprintf("mark scan %d reported", scanID),
		`UPDATE scans SET reported_at = ? WHERE id = ? AND status = ?`, formatTime(now), scanID, ScanCompleted)
}

// ReportSettled reports whether every finding the repo has to post in the
// report of its scan at commit (UnreportedCritical) was posted at least once:
// none is left that never was. A finding posted in a PR that closed since
// counts as posted; it is the report's of the next scan at another commit to
// post again, not a retry's. A finding resolved, muted, given up
// (MaxCommentFailures) or posted at commit before is none to post.
func ReportSettled(ctx context.Context, q Querier, team, project, repo, commit string) (bool, error) {
	fs, err := UnreportedCritical(ctx, q, team, project, repo, commit)
	if err != nil {
		return false, err
	}
	for _, f := range fs {
		if f.ReportedAt == nil {
			return false, nil
		}
	}
	return true, nil
}

// UnreportedScans are the team's completed scans whose report never went
// through (reported_at NULL), oldest first, only the newest completed scan of
// each repo: a report posts the repo's findings, whichever scan found them,
// so the newer one's covers what an older one left.
func UnreportedScans(ctx context.Context, q Querier, team string) ([]Scan, error) {
	rows, err := q.QueryContext(ctx, scanSelect+`
		WHERE id IN (SELECT max(id) FROM scans WHERE team_slug = ? AND status = ? GROUP BY project_key, repo_slug)
		  AND reported_at IS NULL
		ORDER BY id`, team, ScanCompleted)
	if err != nil {
		return nil, fmt.Errorf("unreported scans: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Scan
	for rows.Next() {
		s, err := readScan(rows)
		if err != nil {
			return nil, fmt.Errorf("unreported scans: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// FailChunk records a failure at the cursor in one transaction: the failed
// call's row when there was a call (nil for a clone or read failure), and
// failed_attempts + 1. Returns the failures in a row now; the cursor stays.
// ErrNotFound when the scan is not running.
func FailChunk(ctx context.Context, db *sql.DB, scanID int64, call *Call, now time.Time) (int, error) {
	var n int
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		if call != nil {
			if _, err := InsertCall(ctx, tx, *call); err != nil {
				return err
			}
		}
		err := tx.QueryRowContext(ctx, `
			UPDATE scans SET failed_attempts = failed_attempts + 1, updated_at = ?
			WHERE id = ? AND status = ? RETURNING failed_attempts`,
			formatTime(now), scanID, ScanRunning).Scan(&n)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("fail chunk of scan %d: %w", scanID, ErrNotFound)
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// scanSelect is the SELECT readScan scans; callers add WHERE/ORDER.
const scanSelect = `
	SELECT id, team_slug, project_key, repo_slug, branch, commit_id, status, end_reason, repo_profile,
	       team_notes, next_index, next_line, order_hash, files_total, files_unchanged, files_client_unread, quiet_files, files_scanned, files_skipped, failed_attempts,
	       chunks_scanned, started_at, updated_at, finished_at, reported_at
	FROM scans`

type rowScanner interface{ Scan(dest ...any) error }

func readScan(r rowScanner) (Scan, error) {
	var s Scan
	var started, updated string
	var finished, reported, quiet *string
	if err := r.Scan(&s.ID, &s.TeamSlug, &s.Project, &s.Repo, &s.Branch, &s.CommitID, &s.Status, &s.EndReason,
		&s.RepoProfile, &s.TeamNotes, &s.NextIndex, &s.NextLine, &s.OrderHash, &s.FilesTotal, &s.FilesUnchanged, &s.FilesClientUnread, &quiet, &s.FilesScanned,
		&s.FilesSkipped, &s.FailedAttempts, &s.ChunksScanned, &started, &updated, &finished, &reported); err != nil {
		return Scan{}, err
	}
	if quiet != nil {
		if err := json.Unmarshal([]byte(*quiet), &s.QuietFiles); err != nil {
			return Scan{}, fmt.Errorf("scan %d: quiet files: %w", s.ID, err)
		}
	}
	var err error
	if s.ReportedAt, err = parseTimePtr("reported_at", reported); err != nil {
		return Scan{}, err
	}
	if s.StartedAt, err = parseTime("started_at", started); err != nil {
		return Scan{}, err
	}
	if s.UpdatedAt, err = parseTime("updated_at", updated); err != nil {
		return Scan{}, err
	}
	if s.FinishedAt, err = parseTimePtr("finished_at", finished); err != nil {
		return Scan{}, err
	}
	return s, nil
}

// oneScan runs query (scanSelect with its WHERE) and reads its one row; nil
// for none.
func oneScan(ctx context.Context, q Querier, query string, args ...any) (*Scan, error) {
	s, err := readScan(q.QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get scan: %w", err)
	}
	return &s, nil
}

// GetScan is the scan with that id, nil when there is none.
func GetScan(ctx context.Context, q Querier, scanID int64) (*Scan, error) {
	return oneScan(ctx, q, scanSelect+` WHERE id = ?`, scanID)
}

// RunningScan is the team's running scan, nil when it has none: the scan
// to resume before picking a repo.
func RunningScan(ctx context.Context, q Querier, team string) (*Scan, error) {
	return oneScan(ctx, q, scanSelect+` WHERE team_slug = ? AND status = ?`, team, ScanRunning)
}

// LastScan is the repo's newest scan of any status, nil when it was never
// scanned.
func LastScan(ctx context.Context, q Querier, team, project, repo string) (*Scan, error) {
	return oneScan(ctx, q, scanSelect+` WHERE team_slug = ? AND project_key = ? AND repo_slug = ?
		ORDER BY id DESC LIMIT 1`, team, project, repo)
}

// LastProfile is the repository profile of the repo's newest completed scan
// that asked the model for it, with when that scan started; "" for none. A
// scan that took its profile over is passed by: the profile would otherwise
// get younger with every scan and never be asked for again.
func LastProfile(ctx context.Context, q Querier, team, project, repo string) (string, time.Time, error) {
	var profile, started string
	err := q.QueryRowContext(ctx, `
		SELECT s.repo_profile, s.started_at FROM scans s
		WHERE s.team_slug = ? AND s.project_key = ? AND s.repo_slug = ? AND s.status = ? AND s.repo_profile IS NOT NULL
		  AND EXISTS (SELECT 1 FROM calls c
		              WHERE c.scan_id = s.id AND c.team_slug = s.team_slug AND c.project_key = s.project_key
		                AND c.repo_slug = s.repo_slug AND c.kind = ? AND c.outcome = ?)
		ORDER BY s.id DESC LIMIT 1`,
		team, project, repo, ScanCompleted, CallProfile, llm.OutcomeOK.String()).Scan(&profile, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, nil
	}
	if err != nil {
		return "", time.Time{}, fmt.Errorf("last profile: %w", err)
	}
	at, err := parseTime("started_at", started)
	return profile, at, err
}

// RotationOrder sorts the candidate repos (the team's repos the caller
// listed, exclusions applied) into the order to try them: repos never
// scanned first, of them the ones known to hold client code alone
// (MarkClientOnly) last; then by the last activity of their newest scan (its
// updated_at), oldest first; ties by project key without case, then repo
// slug. Project keys match the stored scans without case. The caller still
// skips the ones with nothing new to read or whose report PR is open.
func RotationOrder(ctx context.Context, q Querier, team string, candidates []RepoRef) ([]RepoRef, error) {
	last, err := lastScans(ctx, q, team)
	if err != nil {
		return nil, err
	}
	marked, err := clientOnly(ctx, q, team)
	if err != nil {
		return nil, err
	}
	// behind is 1 for a marked repo without a scan: after the first scan the
	// mark says nothing.
	behind := func(k RepoRef) int {
		if marked[k] && last[k] == "" {
			return 1
		}
		return 0
	}
	out := slices.Clone(candidates)
	// The timestamps are fixed-width RFC 3339 UTC text: they sort as text,
	// and "" (never scanned) sorts first.
	slices.SortStableFunc(out, func(a, b RepoRef) int {
		ka, kb := rotationKey(a), rotationKey(b)
		return cmp.Or(cmp.Compare(last[ka], last[kb]), cmp.Compare(behind(ka), behind(kb)),
			cmp.Compare(ka.Project, kb.Project), cmp.Compare(ka.Repo, kb.Repo))
	})
	return out, nil
}

// FirstScansDue are the candidates that were never scanned and are not known
// to hold client code alone: the ones a repo of client code alone waits for.
func FirstScansDue(ctx context.Context, q Querier, team string, candidates []RepoRef) ([]RepoRef, error) {
	last, err := lastScans(ctx, q, team)
	if err != nil {
		return nil, err
	}
	marked, err := clientOnly(ctx, q, team)
	if err != nil {
		return nil, err
	}
	var out []RepoRef
	for _, c := range candidates {
		if k := rotationKey(c); last[k] == "" && !marked[k] {
			out = append(out, c)
		}
	}
	return out, nil
}

// MarkClientOnly records that the repo, never scanned, holds client code
// alone.
func MarkClientOnly(ctx context.Context, q Querier, team, project, repo string, now time.Time) error {
	if _, err := q.ExecContext(ctx, `
		INSERT INTO client_only_repos (team_slug, project_key, repo_slug, seen_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (team_slug, project_key, repo_slug) DO NOTHING`, team, project, repo, formatTime(now)); err != nil {
		return fmt.Errorf("mark client only: %w", err)
	}
	return nil
}

// rotationKey is a repo as the rotation compares it: project keys without case.
func rotationKey(r RepoRef) RepoRef {
	return RepoRef{Project: strings.ToUpper(r.Project), Repo: r.Repo}
}

// lastScans are the last activities of the team's scanned repos, by
// rotationKey.
func lastScans(ctx context.Context, q Querier, team string) (map[RepoRef]string, error) {
	last := map[RepoRef]string{}
	err := eachRow(ctx, q, "rotation", func(rows *sql.Rows) error {
		var project, repo, at string
		if err := rows.Scan(&project, &repo, &at); err != nil {
			return err
		}
		last[RepoRef{Project: project, Repo: repo}] = at
		return nil
	}, `SELECT upper(project_key), repo_slug, max(updated_at) FROM scans WHERE team_slug = ?
		GROUP BY upper(project_key), repo_slug`, team)
	return last, err
}

// clientOnly are the team's repos MarkClientOnly recorded, by rotationKey.
func clientOnly(ctx context.Context, q Querier, team string) (map[RepoRef]bool, error) {
	marked := map[RepoRef]bool{}
	err := eachRow(ctx, q, "client only repos", func(rows *sql.Rows) error {
		var project, repo string
		if err := rows.Scan(&project, &repo); err != nil {
			return err
		}
		marked[RepoRef{Project: project, Repo: repo}] = true
		return nil
	}, `SELECT upper(project_key), repo_slug FROM client_only_repos WHERE team_slug = ?`, team)
	return marked, err
}
