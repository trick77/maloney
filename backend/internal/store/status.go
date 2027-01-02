package store

import (
	"context"
	"database/sql"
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
	ID                int64
	Branch            string
	CommitID          string
	Status            string
	EndReason         *string
	TeamNotes         bool
	NextIndex         int
	FilesTotal        int
	FilesUnchanged    int
	FilesClientUnread int
	FilesScanned      int
	FilesSkipped      int
	FailedAttempts    int
	StartedAt         time.Time
	UpdatedAt         time.Time
	FinishedAt        *time.Time
}

func summaryOf(s Scan) ScanSummary {
	return ScanSummary{ID: s.ID, Branch: s.Branch, CommitID: s.CommitID, Status: s.Status, EndReason: s.EndReason,
		TeamNotes: s.TeamNotes, NextIndex: s.NextIndex, FilesTotal: s.FilesTotal, FilesUnchanged: s.FilesUnchanged,
		FilesClientUnread: s.FilesClientUnread,
		FilesScanned:      s.FilesScanned, FilesSkipped: s.FilesSkipped, FailedAttempts: s.FailedAttempts, StartedAt: s.StartedAt, UpdatedAt: s.UpdatedAt, FinishedAt: s.FinishedAt}
}

// RepoStatus is one scanned repo of a team: its newest scan, its open findings
// counted by verdict (FindingCritical and FindingNotCritical, both keys
// present; open as LifecycleStats has it), and its live report PR (nil without
// one).
type RepoStatus struct {
	Project  string
	Repo     string
	LastScan ScanSummary
	Open     map[string]int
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
		at[RepoRef{Project: s.Project, Repo: s.Repo}] = len(out)
		out = append(out, RepoStatus{Project: s.Project, Repo: s.Repo, LastScan: summaryOf(s),
			Open: map[string]int{FindingCritical: 0, FindingNotCritical: 0}})
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := countOpen(ctx, q, team, out, at); err != nil {
		return nil, err
	}
	if err := attachLivePRs(ctx, q, team, out, at); err != nil {
		return nil, err
	}
	return out, nil
}

func countOpen(ctx context.Context, q Querier, team string, out []RepoStatus, at map[RepoRef]int) error {
	return eachRow(ctx, q, "count open findings", func(rows *sql.Rows) error {
		var project, repo, status string
		var n int
		if err := rows.Scan(&project, &repo, &status, &n); err != nil {
			return err
		}
		if i, ok := at[RepoRef{Project: project, Repo: repo}]; ok {
			out[i].Open[status] = n
		}
		return nil
	}, `SELECT o.project_key, o.repo_slug, o.status, count(*) FROM findings o
		WHERE o.team_slug = ? AND o.status IN (?, ?) AND `+flawOpen+`
		GROUP BY o.project_key, o.repo_slug, o.status`, team, FindingCritical, FindingNotCritical)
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
