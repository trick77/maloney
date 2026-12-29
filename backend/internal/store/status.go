package store

import (
	"context"
	"fmt"
	"time"
)

// The status page's reads. They return figures, states and references only:
// never a finding's text, a repository profile or a secret.

// DayStatus is one scan day of a team: the days row and its calls.
type DayStatus struct {
	Day        string
	ClaimedAt  time.Time
	FinishedAt *time.Time
	Outcome    *string
	// BudgetCalls are the calls counted against the day's budget (profile,
	// scan); Calls all of them, judge rounds included.
	BudgetCalls int
	Calls       int
	// CostNanoUSD sums the priced calls; UnpricedCalls are those without a
	// cost, so a sum over them is a floor, not a total.
	CostNanoUSD   int64
	UnpricedCalls int
}

// TeamDays are the team's last limit scan days, newest first (limit <= 0:
// all).
func TeamDays(ctx context.Context, q Querier, team string, limit int) ([]DayStatus, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := q.QueryContext(ctx, `
		SELECT d.day, d.claimed_at, d.finished_at, d.outcome,
		       count(c.id) FILTER (WHERE c.kind IN (?, ?)),
		       count(c.id),
		       coalesce(sum(c.cost_nano_usd), 0),
		       count(c.id) FILTER (WHERE c.cost_nano_usd IS NULL)
		FROM days d LEFT JOIN calls c ON c.team_slug = d.team_slug AND c.day = d.day
		WHERE d.team_slug = ?
		GROUP BY d.day
		ORDER BY d.day DESC
		LIMIT ?`, CallProfile, CallScan, team, limit)
	if err != nil {
		return nil, fmt.Errorf("team days: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []DayStatus
	for rows.Next() {
		var d Day
		var claimed string
		var finished *string
		var budget, calls, unpriced int
		var cost int64
		if err := rows.Scan(&d.Day, &claimed, &finished, &d.Outcome, &budget, &calls, &cost, &unpriced); err != nil {
			return nil, fmt.Errorf("team days: %w", err)
		}
		if d.ClaimedAt, err = parseTime("claimed_at", claimed); err != nil {
			return nil, err
		}
		if d.FinishedAt, err = parseTimePtr("finished_at", finished); err != nil {
			return nil, err
		}
		out = append(out, DayStatus{Day: d.Day, ClaimedAt: d.ClaimedAt, FinishedAt: d.FinishedAt, Outcome: d.Outcome,
			BudgetCalls: budget, Calls: calls, CostNanoUSD: cost, UnpricedCalls: unpriced})
	}
	return out, rows.Err()
}

// ScanSummary is a scan as the status page shows it: no repository profile.
// Files done of total is FilesScanned + FilesSkipped of FilesTotal.
type ScanSummary struct {
	ID             int64
	Branch         string
	CommitID       string
	Status         string
	EndReason      *string
	NextIndex      int
	FilesTotal     int
	FilesUnchanged int
	FilesScanned   int
	FilesSkipped   int
	FailedAttempts int
	StartedAt      time.Time
	UpdatedAt      time.Time
	FinishedAt     *time.Time
}

func summaryOf(s Scan) ScanSummary {
	return ScanSummary{ID: s.ID, Branch: s.Branch, CommitID: s.CommitID, Status: s.Status, EndReason: s.EndReason,
		NextIndex: s.NextIndex, FilesTotal: s.FilesTotal, FilesUnchanged: s.FilesUnchanged,
		FilesScanned: s.FilesScanned, FilesSkipped: s.FilesSkipped, FailedAttempts: s.FailedAttempts, StartedAt: s.StartedAt, UpdatedAt: s.UpdatedAt, FinishedAt: s.FinishedAt}
}

// RepoStatus is one scanned repo of a team: its newest scan, its findings
// counted by status (every status key present, muted included, 0 when
// none), and its live report PR (nil without one).
type RepoStatus struct {
	Project  string
	Repo     string
	LastScan ScanSummary
	Findings map[string]int
	LivePR   *PR
}

// findingStatuses are the finding states, as the CHECK spells them.
var findingStatuses = []string{FindingDroppedValidation, FindingRepeat, FindingUnjudged, FindingJudgedDropped,
	FindingNotCritical, FindingCritical, FindingMuted}

// RepoStatuses are the team's scanned repos, by project key and repo slug.
// A repo never scanned has no row here.
func RepoStatuses(ctx context.Context, q Querier, team string) ([]RepoStatus, error) {
	rows, err := q.QueryContext(ctx, scanSelect+`
		WHERE id IN (SELECT max(id) FROM scans WHERE team_slug = ? GROUP BY project_key, repo_slug)
		ORDER BY upper(project_key), repo_slug`, team)
	if err != nil {
		return nil, fmt.Errorf("repo statuses: %w", err)
	}
	var out []RepoStatus
	at := map[RepoRef]int{}
	for rows.Next() {
		s, err := readScan(rows)
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("repo statuses: %w", err)
		}
		counts := make(map[string]int, len(findingStatuses))
		for _, st := range findingStatuses {
			counts[st] = 0
		}
		at[RepoRef{Project: s.Project, Repo: s.Repo}] = len(out)
		out = append(out, RepoStatus{Project: s.Project, Repo: s.Repo, LastScan: summaryOf(s), Findings: counts})
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := countFindings(ctx, q, team, out, at); err != nil {
		return nil, err
	}
	if err := attachLivePRs(ctx, q, team, out, at); err != nil {
		return nil, err
	}
	return out, nil
}

func countFindings(ctx context.Context, q Querier, team string, out []RepoStatus, at map[RepoRef]int) error {
	rows, err := q.QueryContext(ctx, `
		SELECT project_key, repo_slug, status, count(*) FROM findings WHERE team_slug = ?
		GROUP BY project_key, repo_slug, status`, team)
	if err != nil {
		return fmt.Errorf("count findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var project, repo, status string
		var n int
		if err := rows.Scan(&project, &repo, &status, &n); err != nil {
			return fmt.Errorf("count findings: %w", err)
		}
		if i, ok := at[RepoRef{Project: project, Repo: repo}]; ok {
			out[i].Findings[status] = n
		}
	}
	return rows.Err()
}

func attachLivePRs(ctx context.Context, q Querier, team string, out []RepoStatus, at map[RepoRef]int) error {
	for ref, i := range at {
		p, err := LivePR(ctx, q, team, ref.Project, ref.Repo)
		if err != nil {
			return err
		}
		out[i].LivePR = p
	}
	return nil
}
