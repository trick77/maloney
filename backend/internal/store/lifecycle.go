package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// OpenFindings are the repo's judged findings (critical and not critical) no
// scan found fixed yet, by file, then oldest first: what a new scan checks
// against its commit (NewScan.Fixed) and, completing, against what it found:
// the ones it missed go to the judge again (recheck, CommitRecheck). A repeat
// is none, the row it repeats stands for it; nor is a muted finding, which the
// mute settles for good. One whose repeat was muted is still among them
// (flawMutes).
func OpenFindings(ctx context.Context, q Querier, team, project, repo string) ([]Finding, error) {
	return queryFindings(ctx, q, findingSelect+`
		WHERE f.team_slug = ? AND f.project_key = ? AND f.repo_slug = ? AND f.status IN (?, ?) AND f.resolved_at IS NULL
		ORDER BY f.file, f.id`, team, project, repo, FindingCritical, FindingNotCritical)
}

// The states a listed finding is in. A muted one is muted whatever became of
// its lines.
const (
	StateOpen     = "open"
	StateResolved = "resolved"
	StateMuted    = "muted"
)

// MaxListedFindings is the most findings one ListFindings returns.
const MaxListedFindings = 500

// FindingFilter picks what ListFindings returns.
type FindingFilter struct {
	Team string
	// Project and Repo narrow it to one repo; both "" is every repo.
	Project string
	Repo    string
	// States (StateOpen, …) and Verdicts (FindingCritical,
	// FindingNotCritical) keep those only; empty keeps all.
	States   []string
	Verdicts []string
	// Limit is the most to return, MaxListedFindings when it is not in
	// 1..MaxListedFindings.
	Limit int
}

// ListedFinding is a judged flaw with where it stands.
type ListedFinding struct {
	// Finding is the judged row: the verdict's reason and proof, when it was
	// first seen (CreatedAt), found fixed (ResolvedAt) and how (ResolvedReason).
	// Its texts come from
	// a model that read repository content: escape them, and mask the evidence
	// and proof when HasSecret. Its ScanPRID, CommentID and ReportedAt are
	// that row's alone; Report is the flaw's.
	Finding Finding
	// State is StateOpen, StateResolved or StateMuted; Verdict FindingCritical
	// or FindingNotCritical, which a mute hides in Finding.Status.
	State   string
	Verdict string
	// Seen is where a scan last found it.
	Seen Sighting
	// JudgedCommitID is the commit the judged row's scan read, which the line
	// numbers of its patch proposal are of, "" when that scan is gone. FixInPlace:
	// they hold at Seen too, as that is the judged row itself or the same blob.
	JudgedCommitID string
	FixInPlace     bool
	// Report is its last report, nil when it was never posted.
	Report *ReportedIn
	// Mute is the newest mute that silences it, nil unless muted.
	Mute *Mute
}

// Sighting is a finding's place at the commit a scan read it at.
type Sighting struct {
	ScanID   int64
	CommitID string
	Line     int
	EndLine  int
}

// ReportedIn is the report PR and the comment in it that hold a finding.
type ReportedIn struct {
	PR        PR
	CommentID int64
	At        time.Time
}

// judgedFlaw keeps, as o, the judged critical and not critical rows, muted
// since or not. A finding muted when it was stored was never judged, and one
// muted as a repeat is its judged row's: both leave a row of their own out.
const judgedFlaw = `(o.status IN ('` + FindingCritical + `', '` + FindingNotCritical + `')
	OR (o.status = '` + FindingMuted + `' AND o.judge_reason IS NOT NULL AND o.repeat_of IS NULL))`

// ListFindings are the team's judged findings matching the filter, newest
// first, one entry per flaw however often it was found again. A finding the
// judge dropped is none. Its Mute is the newest given on one of the flaw's own
// rows; only without one, another finding's that shares a line with it.
func ListFindings(ctx context.Context, q Querier, f FindingFilter) ([]ListedFinding, error) {
	states, err := jsonList(f.States)
	if err != nil {
		return nil, err
	}
	verdicts, err := jsonList(f.Verdicts)
	if err != nil {
		return nil, err
	}
	limit := f.Limit
	if limit < 1 || limit > MaxListedFindings {
		limit = MaxListedFindings
	}
	type refs struct {
		id                   int64
		prRow, comment, mute *int64
		at                   *string
	}
	var out []ListedFinding
	var at []refs
	err = eachRow(ctx, q, "list findings", func(rows *sql.Rows) error {
		var id, scanID int64
		var state, verdict, commit, judgedCommit string
		var inPlace bool
		var line, endLine int
		var prRow, comment, mute *int64
		var posted *string
		if err := rows.Scan(&id, &state, &verdict, &scanID, &commit, &line, &endLine, &prRow, &comment, &posted,
			&mute, &judgedCommit, &inPlace); err != nil {
			return err
		}
		out = append(out, ListedFinding{State: state, Verdict: verdict, JudgedCommitID: judgedCommit, FixInPlace: inPlace,
			Seen: Sighting{ScanID: scanID, CommitID: commit, Line: line, EndLine: endLine}})
		at = append(at, refs{id: id, prRow: prRow, comment: comment, mute: mute, at: posted})
		return nil
	}, `WITH flaws AS (
		    SELECT o.id, o.resolved_at,
		           CASE o.status WHEN ?7 THEN ?8 ELSE o.status END AS verdict,
		           o.status = ?7 AS muted,
		           (`+flawMutes+` ORDER BY EXISTS (SELECT 1 FROM findings x WHERE `+flawRows+` AND x.id = m.finding_id) DESC,
		            m.id DESC LIMIT 1) AS mute_id,
		           `+flawSeen+` AS seen_id,
		           (SELECT x.id FROM findings x WHERE `+flawRows+` AND x.scan_pr_id IS NOT NULL
		            ORDER BY x.reported_at DESC, x.id DESC LIMIT 1) AS posted_id
		    FROM findings o
		    WHERE o.team_slug = ?1 AND (?2 = '' OR o.project_key = ?2) AND (?3 = '' OR o.repo_slug = ?3)
		      AND `+judgedFlaw+`),
		listed AS (
		    SELECT *, CASE WHEN muted OR mute_id IS NOT NULL THEN ?9 WHEN resolved_at IS NOT NULL THEN ?10
		                   ELSE ?11 END AS state
		    FROM flaws)
		SELECT l.id, l.state, l.verdict, seen.scan_id, coalesce(s.commit_id, ''), seen.line, seen.end_line,
		       posted.scan_pr_id, posted.comment_id, posted.reported_at, l.mute_id,
		       coalesce(js.commit_id, ''), seen.id = judged.id OR coalesce(seen.file_oid = judged.file_oid, 0)
		FROM listed l
		JOIN findings seen ON seen.id = l.seen_id
		JOIN findings judged ON judged.id = l.id
		LEFT JOIN scans s ON s.id = seen.scan_id
		LEFT JOIN scans js ON js.id = judged.scan_id
		LEFT JOIN findings posted ON posted.id = l.posted_id
		WHERE (?4 = '[]' OR l.state IN (SELECT value FROM json_each(?4)))
		  AND (?5 = '[]' OR l.verdict IN (SELECT value FROM json_each(?5)))
		ORDER BY l.id DESC LIMIT ?6`,
		f.Team, f.Project, f.Repo, states, verdicts, limit, FindingMuted, FindingCritical, StateMuted, StateResolved, StateOpen)
	if err != nil {
		return nil, err
	}
	var ids, muteIDs []int64
	for _, r := range at {
		ids = append(ids, r.id)
		if r.mute != nil {
			muteIDs = append(muteIDs, *r.mute)
		}
	}
	fs, err := queryFindings(ctx, q, findingSelect+` WHERE f.id IN (SELECT value FROM json_each(?))`, idList(ids))
	if err != nil {
		return nil, err
	}
	ms, err := queryMutes(ctx, q, muteSelect+` WHERE id IN (SELECT value FROM json_each(?))`, idList(muteIDs))
	if err != nil {
		return nil, err
	}
	findings, mutes, prs := map[int64]Finding{}, map[int64]*Mute{}, map[int64]*PR{}
	for _, f := range fs {
		findings[f.ID] = f
	}
	for i := range ms {
		mutes[ms[i].ID] = &ms[i]
	}
	for i, r := range at {
		l := &out[i]
		l.Finding = findings[r.id]
		if r.mute != nil {
			l.Mute = mutes[*r.mute]
		}
		if r.prRow == nil {
			continue
		}
		p, known := prs[*r.prRow]
		if !known {
			if p, err = getPR(ctx, q, prSelect+` WHERE id = ?`, *r.prRow); err != nil {
				return nil, err
			}
			prs[*r.prRow] = p
		}
		posted, err := parseTimePtr("reported_at", r.at)
		if err != nil {
			return nil, err
		}
		if p != nil && r.comment != nil && posted != nil {
			l.Report = &ReportedIn{PR: *p, CommentID: *r.comment, At: *posted}
		}
	}
	// A repo's rows go when its claim is removed, which may happen between the
	// reads.
	return slices.DeleteFunc(out, func(l ListedFinding) bool { return l.Finding.ID == 0 }), nil
}

// idList is ids as the JSON array json_each reads.
func idList(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// AgeBucket is the open findings of an age from From up to, not including,
// To; To 0 is no upper bound.
type AgeBucket struct {
	From, To    time.Duration
	Critical    int
	NotCritical int
}

// day is the unit of the age buckets.
const day = 24 * time.Hour

// ResolvedFigures are findings of one verdict found fixed.
type ResolvedFigures struct {
	// N is their number, Median the median time from when they were first
	// seen to the scan that found them fixed (nearest rank), nil when N is 0.
	N      int
	Median *time.Duration
}

// LifecycleFigures is what LifecycleStats returns. A muted finding is in none
// of them.
type LifecycleFigures struct {
	// Open are the findings open now in the repos asked for, whenever they
	// were created, by age at now: under 7 days, 7 to 30, 30 to 90, and older.
	Open []AgeBucket
	// Critical and NotCritical are the findings found fixed in the window and
	// not found again since, whenever they were created.
	Critical    ResolvedFigures
	NotCritical ResolvedFigures
}

// LifecycleStats are the team's open findings in the repos of keep by age, and
// how long the ones fixed in the window took, in any repo.
func LifecycleStats(ctx context.Context, q Querier, team string, w StatsWindow, now time.Time, keep RepoFilter) (LifecycleFigures, error) {
	out := LifecycleFigures{Open: []AgeBucket{{To: 7 * day}, {From: 7 * day, To: 30 * day},
		{From: 30 * day, To: 90 * day}, {From: 90 * day}}}
	took := map[string][]time.Duration{}
	err := eachRow(ctx, q, "lifecycle stats", func(rows *sql.Rows) error {
		var project, repo, status, createdRaw string
		var resolvedRaw *string
		if err := rows.Scan(&project, &repo, &status, &createdRaw, &resolvedRaw); err != nil {
			return err
		}
		created, err := parseTime("created_at", createdRaw)
		if err != nil {
			return err
		}
		resolved, err := parseTimePtr("resolved_at", resolvedRaw)
		if err != nil {
			return err
		}
		if resolved != nil {
			took[status] = append(took[status], resolved.Sub(created))
			return nil
		}
		if !keep.has(project, repo) {
			return nil
		}
		// The last bucket that starts at or before the age; one from the
		// future is new.
		i := len(out.Open) - 1
		for i > 0 && now.Sub(created) < out.Open[i].From {
			i--
		}
		if status == FindingCritical {
			out.Open[i].Critical++
		} else {
			out.Open[i].NotCritical++
		}
		return nil
	}, `SELECT o.project_key, o.repo_slug, o.status, o.created_at, o.resolved_at FROM findings o
		WHERE o.team_slug = ? AND o.status IN (?, ?) AND (o.resolved_at IS NULL OR o.resolved_at >= ?)
		  AND NOT EXISTS (`+flawMutes+`)`, team, FindingCritical, FindingNotCritical, formatTime(w.Since))
	if err != nil {
		return LifecycleFigures{}, err
	}
	figures := func(ds []time.Duration) ResolvedFigures {
		slices.Sort(ds)
		return ResolvedFigures{N: len(ds), Median: nearestRank(ds, 50)}
	}
	out.Critical, out.NotCritical = figures(took[FindingCritical]), figures(took[FindingNotCritical])
	return out, nil
}

// flawOpen keeps, as o, the flaws open now, of the critical and not critical
// rows its caller picks: no scan found them fixed and no mute silences them.
const flawOpen = `(o.resolved_at IS NULL AND NOT EXISTS (` + flawMutes + `))`

// OpenCriticalFigures is what OpenCritical returns.
type OpenCriticalFigures struct {
	// N are the critical findings open now, as LifecycleStats counts them;
	// InPRs those of them posted in a live report PR, PRs how many such PRs
	// hold them.
	N, InPRs, PRs int
	// LeftOut are the ones open in repos the filter leaves out, not in N,
	// LeftOutRepos how many such repos have any.
	LeftOut, LeftOutRepos int
}

// OpenCritical counts the open critical findings in the team's repos of keep
// and the live report PRs they wait in. A finding whose PR was closed without
// a fix is open and in none.
func OpenCritical(ctx context.Context, q Querier, team string, keep RepoFilter) (OpenCriticalFigures, error) {
	var out OpenCriticalFigures
	// A PR is one repo's, so the repos' PRs add up.
	err := eachRow(ctx, q, "open critical findings", func(rows *sql.Rows) error {
		var project, repo string
		var n, in, prs int
		if err := rows.Scan(&project, &repo, &n, &in, &prs); err != nil {
			return err
		}
		if keep.has(project, repo) {
			out.N, out.InPRs, out.PRs = out.N+n, out.InPRs+in, out.PRs+prs
		} else {
			out.LeftOut, out.LeftOutRepos = out.LeftOut+n, out.LeftOutRepos+1
		}
		return nil
	}, `WITH flaws AS (
		    SELECT o.project_key, o.repo_slug,
		           (SELECT p.id FROM findings x JOIN prs p ON p.id = x.scan_pr_id
		            WHERE `+flawRows+` AND p.state IN (?, ?) ORDER BY p.id DESC LIMIT 1) AS pr
		    FROM findings o
		    WHERE o.team_slug = ? AND o.status = ? AND `+flawOpen+`)
		SELECT project_key, repo_slug, count(*), count(pr), count(DISTINCT pr) FROM flaws GROUP BY project_key, repo_slug`,
		PROpening, PROpen, team, FindingCritical)
	if err != nil {
		return OpenCriticalFigures{}, err
	}
	return out, nil
}

// resolve marks the findings fixed as of scan scanID, for reason
// (ResolvedGone, ResolvedJudgeCleared, before the recheck
// ResolvedNotFoundAgain). One muted or resolved since the caller read it is
// left as it is.
func resolve(ctx context.Context, q Querier, scanID int64, findingIDs []int64, reason string, now time.Time) error {
	for _, id := range findingIDs {
		if _, err := q.ExecContext(ctx, `
			UPDATE findings SET resolved_at = ?, resolved_scan_id = ?, resolved_reason = ?
			WHERE id = ? AND status IN (?, ?) AND resolved_at IS NULL`,
			formatTime(now), scanID, reason, id, FindingCritical, FindingNotCritical); err != nil {
			return fmt.Errorf("resolve finding %d: %w", id, err)
		}
	}
	return nil
}

// reopen opens a resolved finding again, found again by a scan; false when it
// was not resolved.
func reopen(ctx context.Context, q Querier, findingID int64) (bool, error) {
	res, err := q.ExecContext(ctx, `
		UPDATE findings SET resolved_at = NULL, resolved_scan_id = NULL, resolved_reason = NULL
		WHERE id = ? AND resolved_at IS NOT NULL`, findingID)
	if err != nil {
		return false, fmt.Errorf("reopen finding %d: %w", findingID, err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
