package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Day outcomes the runner writes with FinishDay. days.outcome has no CHECK:
// these are the values the status page knows.
const (
	// DayBudgetSpent: the day's calls are used up.
	DayBudgetSpent = "budget_spent"
	// DayRepoLimit: the day's repos (config.Scan.MaxReposPerDay) got their
	// scan work, calls left over.
	DayRepoLimit = "repo_limit"
	// DayNothingToScan: every repo was skipped (unchanged head, open report
	// PR, excluded) before the budget ran out.
	DayNothingToScan = "nothing_to_scan"
	// DayFailed: the day ended on an error (Bitbucket, git, the store).
	DayFailed = "failed"
	// DayModelFailed: a model call failed (profile, scan or the judge at a
	// scan's end) and ended the day, so the failures in a row that abandon a
	// scan fall on separate days and a short outage costs no scan.
	DayModelFailed = "model_failed"
	// DayBitbucketFailed: Bitbucket failed on the running scan's repo (repo
	// info, branch head) and ended the day, the failure counted at the
	// scan's cursor: the MaxFailures-th in a row abandons the scan and frees
	// the team's slot instead.
	DayBitbucketFailed = "bitbucket_failed"
	// DayInterrupted: the day was still open when a later one started (a
	// shutdown outlasted the next day's start); its running scan, if any,
	// goes on in the later day.
	DayInterrupted = "interrupted"
)

// FinishDaysBefore finishes every open day of the team older than day with
// outcome at now, and returns how many it finished. Days compare as text:
// 'YYYY-MM-DD' sorts as dates do.
func FinishDaysBefore(ctx context.Context, q Querier, team, day, outcome string, now time.Time) (int, error) {
	res, err := q.ExecContext(ctx, `
		UPDATE days SET finished_at = ?, outcome = ? WHERE team_slug = ? AND day < ? AND finished_at IS NULL`,
		formatTime(now), outcome, team, day)
	if err != nil {
		return 0, fmt.Errorf("finish days before %s: %w", day, err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// ClaimDay is the team's row for the scan day, written by the first call
// of the day (claimed_at = now); created is true for that call only.
func ClaimDay(ctx context.Context, q Querier, team, day string, now time.Time) (d Day, created bool, err error) {
	res, err := q.ExecContext(ctx, `
		INSERT INTO days (team_slug, day, claimed_at) VALUES (?, ?, ?)
		ON CONFLICT (team_slug, day) DO NOTHING`, team, day, formatTime(now))
	if err != nil {
		return Day{}, false, fmt.Errorf("claim day: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Day{}, false, err
	}
	got, err := GetDay(ctx, q, team, day)
	if err != nil {
		return Day{}, false, err
	}
	if got == nil {
		return Day{}, false, fmt.Errorf("claim day: %s %s vanished", team, day)
	}
	return *got, n == 1, nil
}

// GetDay is the team's row for the scan day, nil when not claimed.
func GetDay(ctx context.Context, q Querier, team, day string) (*Day, error) {
	var d Day
	var claimed string
	var finished *string
	err := q.QueryRowContext(ctx, `
		SELECT team_slug, day, claimed_at, finished_at, outcome, scan_id FROM days
		WHERE team_slug = ? AND day = ?`, team, day).
		Scan(&d.TeamSlug, &d.Day, &claimed, &finished, &d.Outcome, &d.ScanID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get day: %w", err)
	}
	if d.ClaimedAt, err = parseTime("claimed_at", claimed); err != nil {
		return nil, err
	}
	if d.FinishedAt, err = parseTimePtr("finished_at", finished); err != nil {
		return nil, err
	}
	return &d, nil
}

// SetDayScan records the scan worked on last that day.
func SetDayScan(ctx context.Context, q Querier, team, day string, scanID int64) error {
	return execOne(ctx, q, "set day scan", `UPDATE days SET scan_id = ? WHERE team_slug = ? AND day = ?`,
		scanID, team, day)
}

// FinishDay closes the day with outcome (DayBudgetSpent, …) at now, once:
// false when it was finished already, which keeps the first outcome.
func FinishDay(ctx context.Context, q Querier, team, day, outcome string, now time.Time) (bool, error) {
	res, err := q.ExecContext(ctx, `
		UPDATE days SET finished_at = ?, outcome = ? WHERE team_slug = ? AND day = ? AND finished_at IS NULL`,
		formatTime(now), outcome, team, day)
	if err != nil {
		return false, fmt.Errorf("finish day: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		d, err := GetDay(ctx, q, team, day)
		if err != nil {
			return false, err
		}
		if d == nil {
			return false, fmt.Errorf("finish day: %s %s not claimed", team, day)
		}
	}
	return n == 1, nil
}

// BudgetCallsUsed counts the team's calls on the scan day that count
// against the daily budget: kinds profile and scan, whatever their outcome
// (a timed-out call was still made). Judge calls do not count; they have
// their own cap per chunk (scan.MaxJudgeRounds).
func BudgetCallsUsed(ctx context.Context, q Querier, team, day string) (int, error) {
	var n int
	if err := q.QueryRowContext(ctx, `
		SELECT count(*) FROM calls WHERE team_slug = ? AND day = ? AND kind IN (?, ?)`,
		team, day, CallProfile, CallScan).Scan(&n); err != nil {
		return 0, fmt.Errorf("count budget calls: %w", err)
	}
	return n, nil
}

// DayRepos are the repos the team's scan day worked on: those with a model
// call of the day, of any kind, and the repo of the day's last scan
// (days.scan_id, set before its first call), which covers a scan that
// completed without one. A restart counts them again from here.
func DayRepos(ctx context.Context, q Querier, team, day string) ([]RepoRef, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT project_key, repo_slug FROM calls WHERE team_slug = ? AND day = ?
		UNION
		SELECT s.project_key, s.repo_slug FROM days d JOIN scans s ON s.id = d.scan_id
		WHERE d.team_slug = ? AND d.day = ?`, team, day, team, day)
	if err != nil {
		return nil, fmt.Errorf("day repos: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []RepoRef
	for rows.Next() {
		var project, repo string
		if err := rows.Scan(&project, &repo); err != nil {
			return nil, fmt.Errorf("day repos: %w", err)
		}
		out = append(out, RepoRef{Project: project, Repo: repo})
	}
	return out, rows.Err()
}

// RemainingBudget is maxCalls less BudgetCallsUsed, never below 0.
func RemainingBudget(ctx context.Context, q Querier, team, day string, maxCalls int) (int, error) {
	used, err := BudgetCallsUsed(ctx, q, team, day)
	if err != nil {
		return 0, err
	}
	return max(0, maxCalls-used), nil
}

// execOne runs an UPDATE that must hit exactly one row.
func execOne(ctx context.Context, q Querier, what, query string, args ...any) error {
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%s: %w", what, ErrNotFound)
	}
	return nil
}

// ErrNotFound is an update whose row is not there, or not in the state the
// update needs (a scan no longer running, a PR no longer opening).
var ErrNotFound = errors.New("no such row in that state")
