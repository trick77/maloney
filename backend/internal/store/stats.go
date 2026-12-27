package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"
)

// The statistics page's reads, per team and window. They return numbers,
// states, category ids, model profile ids and repo names only: never a
// finding's text, a file path, a repository profile or a secret. No figure is
// withheld for thin data: the counts beside it let the page decide.

// StatsWindow is the time a statistic covers: from Since on, no upper bound.
type StatsWindow struct {
	// Since bounds the timestamp columns: a row counts from Since on, whole
	// seconds.
	Since time.Time
	// SinceDay ('YYYY-MM-DD', the local scan day) bounds days.day.
	SinceDay string
}

// CategoryCount is the number of findings of one category id.
type CategoryCount struct {
	Category string
	N        int
}

// FindingFigures is what FindingStats returns.
type FindingFigures struct {
	// ByStatus are the findings created in the window by their status now,
	// every status key present, 0 when none.
	ByStatus map[string]int
	// Reported are the findings posted in a report PR in the window, whenever
	// they were created; ReportedMuted those of them muted since (false
	// positives).
	Reported      int
	ReportedMuted int
	// Categories are the critical findings created in the window by category,
	// most first, then by category; a muted one is no longer critical.
	Categories []CategoryCount
}

// FindingStats are the team's findings of the window.
func FindingStats(ctx context.Context, q Querier, team string, w StatsWindow) (FindingFigures, error) {
	since := formatTime(w.Since)
	out := FindingFigures{ByStatus: make(map[string]int, len(findingStatuses))}
	for _, st := range findingStatuses {
		out.ByStatus[st] = 0
	}
	err := eachRow(ctx, q, "finding stats", func(rows *sql.Rows) error {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return err
		}
		out.ByStatus[status] = n
		return nil
	}, `SELECT status, count(*) FROM findings WHERE team_slug = ? AND created_at >= ? GROUP BY status`, team, since)
	if err != nil {
		return FindingFigures{}, err
	}
	var reported, muted int
	if err := q.QueryRowContext(ctx, `
		SELECT count(*), count(*) FILTER (WHERE status = ?) FROM findings
		WHERE team_slug = ? AND reported_at >= ?`, FindingMuted, team, since).Scan(&reported, &muted); err != nil {
		return FindingFigures{}, fmt.Errorf("finding stats: %w", err)
	}
	out.Reported, out.ReportedMuted = reported, muted
	err = eachRow(ctx, q, "finding stats", func(rows *sql.Rows) error {
		var category string
		var n int
		if err := rows.Scan(&category, &n); err != nil {
			return err
		}
		out.Categories = append(out.Categories, CategoryCount{Category: category, N: n})
		return nil
	}, `SELECT category, count(*) FROM findings WHERE team_slug = ? AND status = ? AND created_at >= ?
		GROUP BY category ORDER BY count(*) DESC, category`, team, FindingCritical, since)
	if err != nil {
		return FindingFigures{}, err
	}
	return out, nil
}

// PRFigures is what PRStats returns.
type PRFigures struct {
	// Merged and Declined are the report PRs in that state now whose last
	// state change is in the window.
	Merged   int
	Declined int
	// Open are the PRs open or opening now, whatever their age.
	Open int
	// OldestOpen is when the longest open of the PRs open now was first
	// opened; nil when none is open.
	OldestOpen *time.Time
	// Closed are the PRs of Merged and Declined whose opening is known;
	// MedianToClose is the median time from their first opening to their last
	// state change (time spent declined before a reopen included), nil when
	// Closed is 0. An even count takes the lower middle.
	Closed        int
	MedianToClose *time.Duration
	// Reopens are the times in the window a declined PR was opened again.
	Reopens int
}

// PRStats are the team's report PRs of the window. The time is not used: no
// figure is relative to now, the page derives an age from OldestOpen.
func PRStats(ctx context.Context, q Querier, team string, w StatsWindow, _ time.Time) (PRFigures, error) {
	since := formatTime(w.Since)
	var out PRFigures
	var toClose []time.Duration
	// Events are ordered by id: two of them may share a second.
	err := eachRow(ctx, q, "pr stats", func(rows *sql.Rows) error {
		var state string
		var openedRaw, lastRaw *string
		if err := rows.Scan(&state, &openedRaw, &lastRaw); err != nil {
			return err
		}
		opened, err := parseTimePtr("created_at", openedRaw)
		if err != nil {
			return err
		}
		if state == PROpening || state == PROpen {
			out.Open++
			if state == PROpen && opened != nil && (out.OldestOpen == nil || opened.Before(*out.OldestOpen)) {
				out.OldestOpen = opened
			}
			return nil
		}
		if lastRaw == nil || *lastRaw < since {
			return nil
		}
		last, err := parseTime("created_at", *lastRaw)
		if err != nil {
			return err
		}
		if state == PRMerged {
			out.Merged++
		} else {
			out.Declined++
		}
		if opened != nil {
			toClose = append(toClose, last.Sub(*opened))
		}
		return nil
	}, `SELECT p.state,
		       (SELECT e.created_at FROM pr_events e WHERE e.pr_row_id = p.id AND e.state = ?2 ORDER BY e.id LIMIT 1),
		       (SELECT e.created_at FROM pr_events e WHERE e.pr_row_id = p.id ORDER BY e.id DESC LIMIT 1)
		FROM prs p WHERE p.team_slug = ?1 AND p.state IN (?2, ?3, ?4, ?5)`,
		team, PROpen, PROpening, PRMerged, PRDeclined)
	if err != nil {
		return PRFigures{}, err
	}
	slices.Sort(toClose)
	out.Closed, out.MedianToClose = len(toClose), nearestRank(toClose, 50)

	var reopens int
	if err := q.QueryRowContext(ctx, `
		SELECT count(*) FROM (
		    SELECT state, created_at, lag(state) OVER (PARTITION BY pr_row_id ORDER BY id) AS before
		    FROM pr_events WHERE team_slug = ?)
		WHERE state = ? AND before = ? AND created_at >= ?`, team, PROpen, PRDeclined, since).Scan(&reopens); err != nil {
		return PRFigures{}, fmt.Errorf("pr stats: %w", err)
	}
	out.Reopens = reopens
	return out, nil
}

// DayCost is what one scan day of a team cost.
type DayCost struct {
	Day string
	// NanoUSD sums the day's priced calls, a floor when UnpricedCalls (those
	// of Calls without a cost) is not 0.
	NanoUSD       int64
	Calls         int
	UnpricedCalls int
}

// CostFigures is what CostStats returns.
type CostFigures struct {
	// NanoUSD sums the priced calls of the window, a floor when UnpricedCalls
	// (those of Calls without a cost) is not 0.
	NanoUSD       int64
	Calls         int
	UnpricedCalls int
	// ByKind is NanoUSD by call kind (CallProfile, CallScan, CallJudge), every
	// key present. UnpricedByKind is UnpricedCalls the same way: a kind's
	// ByKind is a floor when it is not 0.
	ByKind         map[string]int64
	UnpricedByKind map[string]int
	// Days are the scan days from SinceDay on, oldest first, 0 for a day
	// without calls. A day the team did not scan has no entry. Their sum may
	// differ from NanoUSD, which goes by the calls' time, not their scan day.
	Days []DayCost
	// CompletedScans are the scans completed in the window.
	CompletedScans int
}

// CostStats are the team's model costs of the window.
func CostStats(ctx context.Context, q Querier, team string, w StatsWindow) (CostFigures, error) {
	since := formatTime(w.Since)
	out := CostFigures{ByKind: map[string]int64{CallProfile: 0, CallScan: 0, CallJudge: 0},
		UnpricedByKind: map[string]int{CallProfile: 0, CallScan: 0, CallJudge: 0}}
	err := eachRow(ctx, q, "cost stats", func(rows *sql.Rows) error {
		var kind string
		var cost int64
		var calls, unpriced int
		if err := rows.Scan(&kind, &cost, &calls, &unpriced); err != nil {
			return err
		}
		out.ByKind[kind] = cost
		out.UnpricedByKind[kind] = unpriced
		out.NanoUSD += cost
		out.Calls += calls
		out.UnpricedCalls += unpriced
		return nil
	}, `SELECT kind, coalesce(sum(cost_nano_usd), 0), count(*), count(*) FILTER (WHERE cost_nano_usd IS NULL)
		FROM calls WHERE team_slug = ? AND created_at >= ? GROUP BY kind`, team, since)
	if err != nil {
		return CostFigures{}, err
	}
	err = eachRow(ctx, q, "cost stats", func(rows *sql.Rows) error {
		var day string
		var cost int64
		var calls, unpriced int
		if err := rows.Scan(&day, &cost, &calls, &unpriced); err != nil {
			return err
		}
		out.Days = append(out.Days, DayCost{Day: day, NanoUSD: cost, Calls: calls, UnpricedCalls: unpriced})
		return nil
	}, `SELECT d.day, coalesce(sum(c.cost_nano_usd), 0), count(c.id), count(c.id) FILTER (WHERE c.cost_nano_usd IS NULL)
		FROM days d LEFT JOIN calls c ON c.team_slug = d.team_slug AND c.day = d.day
		WHERE d.team_slug = ? AND d.day >= ?
		GROUP BY d.day ORDER BY d.day`, team, w.SinceDay)
	if err != nil {
		return CostFigures{}, err
	}
	var completed int
	if err := q.QueryRowContext(ctx, `
		SELECT count(*) FROM scans WHERE team_slug = ? AND status = ? AND finished_at >= ?`,
		team, ScanCompleted, since).Scan(&completed); err != nil {
		return CostFigures{}, fmt.Errorf("cost stats: %w", err)
	}
	out.CompletedScans = completed
	return out, nil
}

// TokenFigures is what TokenStats returns. A count the endpoint did not
// report adds 0.
type TokenFigures struct {
	// InputUncached, CacheRead and CacheWrite are the lanes of the input;
	// Input is the endpoint's input total, the lanes included.
	InputUncached int64
	CacheRead     int64
	CacheWrite    int64
	Input         int64
	// Output is the output total, Reasoning the reasoning tokens the endpoint
	// reported.
	Output    int64
	Reasoning int64
	// PricedNanoUSD and PricedTokens (input and output) cover the calls with
	// a cost only: their quotient is the effective price.
	PricedNanoUSD int64
	PricedTokens  int64
}

// TokenStats are the tokens of the team's calls of the window.
func TokenStats(ctx context.Context, q Querier, team string, w StatsWindow) (TokenFigures, error) {
	var uncached, read, write, input, output, reasoning, cost, priced int64
	if err := q.QueryRowContext(ctx, `
		SELECT coalesce(sum(input_uncached_tokens), 0), coalesce(sum(cache_read_tokens), 0),
		       coalesce(sum(cache_write_tokens), 0), coalesce(sum(input_tokens), 0),
		       coalesce(sum(output_tokens), 0), coalesce(sum(reasoning_tokens), 0),
		       coalesce(sum(cost_nano_usd), 0),
		       coalesce(sum(coalesce(input_tokens, 0) + coalesce(output_tokens, 0))
		                FILTER (WHERE cost_nano_usd IS NOT NULL), 0)
		FROM calls WHERE team_slug = ? AND created_at >= ?`, team, formatTime(w.Since)).
		Scan(&uncached, &read, &write, &input, &output, &reasoning, &cost, &priced); err != nil {
		return TokenFigures{}, fmt.Errorf("token stats: %w", err)
	}
	return TokenFigures{InputUncached: uncached, CacheRead: read, CacheWrite: write, Input: input, Output: output,
		Reasoning: reasoning, PricedNanoUSD: cost, PricedTokens: priced}, nil
}

// ModelCost is what the calls on one model profile cost.
type ModelCost struct {
	// Profile is the llmwire profile id, "" for calls that never answered.
	Profile string
	// Calls are all calls on it, UnpricedCalls those without a cost.
	Calls int
	// Tokens are the input and output tokens of all calls, PricedTokens those
	// of the calls with a cost: NanoUSD / PricedTokens is the effective price.
	Tokens        int64
	NanoUSD       int64
	PricedTokens  int64
	UnpricedCalls int
}

// ModelCosts are the team's calls of the window by model profile, most
// expensive first, then by profile. NanoUSD sums to CostStats' NanoUSD.
func ModelCosts(ctx context.Context, q Querier, team string, w StatsWindow) ([]ModelCost, error) {
	var out []ModelCost
	err := eachRow(ctx, q, "model costs", func(rows *sql.Rows) error {
		var profile string
		var calls, unpriced int
		var tokens, cost, priced int64
		if err := rows.Scan(&profile, &calls, &tokens, &cost, &priced, &unpriced); err != nil {
			return err
		}
		out = append(out, ModelCost{Profile: profile, Calls: calls, Tokens: tokens, NanoUSD: cost,
			PricedTokens: priced, UnpricedCalls: unpriced})
		return nil
	}, `SELECT coalesce(profile, '') AS model_profile, count(*),
		       sum(coalesce(input_tokens, 0) + coalesce(output_tokens, 0)),
		       coalesce(sum(cost_nano_usd), 0) AS nano_usd,
		       coalesce(sum(coalesce(input_tokens, 0) + coalesce(output_tokens, 0))
		                FILTER (WHERE cost_nano_usd IS NOT NULL), 0),
		       count(*) FILTER (WHERE cost_nano_usd IS NULL)
		FROM calls WHERE team_slug = ? AND created_at >= ?
		GROUP BY model_profile ORDER BY nano_usd DESC, model_profile`, team, formatTime(w.Since))
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RepoCost is what the calls on one repo cost.
type RepoCost struct {
	Project string
	Repo    string
	// NanoUSD sums the repo's priced calls of the window, a floor when
	// UnpricedCalls (its calls of the window without a cost) is not 0.
	NanoUSD       int64
	UnpricedCalls int
	// LastScanNanoUSD sums all priced calls of the repo's newest scan, of any
	// status, running included, and whether in the window or not; 0 when the
	// repo has no scan. A floor when LastScanUnpricedCalls (that scan's calls
	// without a cost) is not 0.
	LastScanNanoUSD       int64
	LastScanUnpricedCalls int
}

// RepoCosts are the team's repos with a call in the window, most expensive
// first, then by project key and repo slug. NanoUSD sums to CostStats'
// NanoUSD.
func RepoCosts(ctx context.Context, q Querier, team string, w StatsWindow) ([]RepoCost, error) {
	var out []RepoCost
	// last matches the repo and the scan's time besides the scan id: a purge
	// frees the ids of a repo's scans for reuse, by the same repo too, and
	// keeps its calls.
	err := eachRow(ctx, q, "repo costs", func(rows *sql.Rows) error {
		var project, repo string
		var cost, last int64
		var unpriced, lastUnpriced int
		if err := rows.Scan(&project, &repo, &cost, &unpriced, &last, &lastUnpriced); err != nil {
			return err
		}
		out = append(out, RepoCost{Project: project, Repo: repo, NanoUSD: cost, UnpricedCalls: unpriced,
			LastScanNanoUSD: last, LastScanUnpricedCalls: lastUnpriced})
		return nil
	}, `WITH spent AS (
		    SELECT project_key, repo_slug, coalesce(sum(cost_nano_usd), 0) AS nano_usd,
		           count(*) FILTER (WHERE cost_nano_usd IS NULL) AS unpriced
		    FROM calls WHERE team_slug = ?1 AND created_at >= ?2 GROUP BY project_key, repo_slug),
		newest AS (
		    SELECT id, project_key, repo_slug, started_at FROM scans
		    WHERE id IN (SELECT max(id) FROM scans WHERE team_slug = ?1 GROUP BY project_key, repo_slug)),
		last AS (
		    SELECT c.project_key, c.repo_slug, sum(c.cost_nano_usd) AS nano_usd,
		           count(*) FILTER (WHERE c.cost_nano_usd IS NULL) AS unpriced
		    FROM calls c JOIN newest n
		      ON n.id = c.scan_id AND n.project_key = c.project_key AND n.repo_slug = c.repo_slug
		         AND c.created_at >= n.started_at
		    WHERE c.team_slug = ?1 GROUP BY c.project_key, c.repo_slug)
		SELECT s.project_key, s.repo_slug, s.nano_usd, s.unpriced, coalesce(l.nano_usd, 0), coalesce(l.unpriced, 0)
		FROM spent s LEFT JOIN last l ON l.project_key = s.project_key AND l.repo_slug = s.repo_slug
		ORDER BY s.nano_usd DESC, s.project_key, s.repo_slug`, team, formatTime(w.Since))
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CoverageFigures is what CoverageStats returns.
type CoverageFigures struct {
	// Completed are the repos with a scan completed in the window,
	// EverCompleted those with one at any time; both by project key and repo
	// slug. A scan ended at the chunk limit counts as completed.
	Completed     []RepoRef
	EverCompleted []RepoRef
	// Rounds is the time between the ends of the repo's two newest completed
	// scans, at any time; a repo with fewer has no entry.
	Rounds map[RepoRef]time.Duration
	// FilesTotal and FilesSkipped sum the files of the scans ended in the
	// window, whatever their status.
	FilesTotal   int64
	FilesSkipped int64
	// TooLarge, Abandoned and ChunkLimit are the scans ended in the window
	// that way: over the clone size limit, given up, or completed at the
	// per-repo chunk cap with files left.
	TooLarge   int
	Abandoned  int
	ChunkLimit int
}

// CoverageStats are what the team's scans of the window covered.
func CoverageStats(ctx context.Context, q Querier, team string, w StatsWindow) (CoverageFigures, error) {
	since := formatTime(w.Since)
	out := CoverageFigures{Rounds: map[RepoRef]time.Duration{}}
	// The two newest completed scans of each repo, the newest first: when any
	// of a repo's is in the window, its newest is.
	var newest time.Time
	err := eachRow(ctx, q, "coverage stats", func(rows *sql.Rows) error {
		var project, repo, raw string
		var nth int
		if err := rows.Scan(&project, &repo, &raw, &nth); err != nil {
			return err
		}
		finished, err := parseTime("finished_at", raw)
		if err != nil {
			return err
		}
		ref := RepoRef{Project: project, Repo: repo}
		if nth > 1 {
			out.Rounds[ref] = newest.Sub(finished)
			return nil
		}
		newest = finished
		out.EverCompleted = append(out.EverCompleted, ref)
		if raw >= since {
			out.Completed = append(out.Completed, ref)
		}
		return nil
	}, `SELECT project_key, repo_slug, finished_at, nth FROM (
		    SELECT project_key, repo_slug, finished_at,
		           row_number() OVER (PARTITION BY project_key, repo_slug ORDER BY finished_at DESC, id DESC) AS nth
		    FROM scans WHERE team_slug = ? AND status = ? AND finished_at IS NOT NULL)
		WHERE nth <= 2 ORDER BY project_key, repo_slug, nth`, team, ScanCompleted)
	if err != nil {
		return CoverageFigures{}, err
	}
	var total, skipped int64
	var tooLarge, abandoned, chunkLimit int
	if err := q.QueryRowContext(ctx, `
		SELECT coalesce(sum(files_total), 0), coalesce(sum(files_skipped), 0),
		       count(*) FILTER (WHERE status = ?), count(*) FILTER (WHERE status = ?),
		       count(*) FILTER (WHERE status = ? AND end_reason = ?)
		FROM scans WHERE team_slug = ? AND finished_at >= ?`,
		ScanTooLarge, ScanAbandoned, ScanCompleted, EndChunkLimit, team, since).
		Scan(&total, &skipped, &tooLarge, &abandoned, &chunkLimit); err != nil {
		return CoverageFigures{}, fmt.Errorf("coverage stats: %w", err)
	}
	out.FilesTotal, out.FilesSkipped = total, skipped
	out.TooLarge, out.Abandoned, out.ChunkLimit = tooLarge, abandoned, chunkLimit
	return out, nil
}

// CallFigures is what CallStats returns.
type CallFigures struct {
	Calls int
	// ByOutcome are the calls by outcome (llm.Outcome's names), only the
	// outcomes that occur.
	ByOutcome map[string]int
	// Timed are the calls with a measured duration; P50 and P95 are its
	// percentiles (nearest rank), nil when Timed is 0.
	Timed int
	P50   *time.Duration
	P95   *time.Duration
	// JudgeCalls are the judge's calls, JudgeFirstRounds those of them that
	// opened a judge run (round 1): their quotient is the rounds per run.
	JudgeCalls       int
	JudgeFirstRounds int
}

// CallStats are the team's model calls of the window.
func CallStats(ctx context.Context, q Querier, team string, w StatsWindow) (CallFigures, error) {
	since := formatTime(w.Since)
	out := CallFigures{ByOutcome: map[string]int{}}
	err := eachRow(ctx, q, "call stats", func(rows *sql.Rows) error {
		var outcome string
		var calls, judge, first int
		if err := rows.Scan(&outcome, &calls, &judge, &first); err != nil {
			return err
		}
		out.ByOutcome[outcome] = calls
		out.Calls += calls
		out.JudgeCalls += judge
		out.JudgeFirstRounds += first
		return nil
	}, `SELECT outcome, count(*), count(*) FILTER (WHERE kind = ?1), count(*) FILTER (WHERE kind = ?1 AND round = 1)
		FROM calls WHERE team_slug = ?2 AND created_at >= ?3 GROUP BY outcome`, CallJudge, team, since)
	if err != nil {
		return CallFigures{}, err
	}
	var took []time.Duration
	err = eachRow(ctx, q, "call stats", func(rows *sql.Rows) error {
		var ms int64
		if err := rows.Scan(&ms); err != nil {
			return err
		}
		took = append(took, time.Duration(ms)*time.Millisecond)
		return nil
	}, `SELECT total_ms FROM calls WHERE team_slug = ? AND created_at >= ? AND total_ms IS NOT NULL
		ORDER BY total_ms`, team, since)
	if err != nil {
		return CallFigures{}, err
	}
	out.Timed, out.P50, out.P95 = len(took), nearestRank(took, 50), nearestRank(took, 95)
	return out, nil
}

// ForgeFigures is what ForgeStats returns.
type ForgeFigures struct {
	// Fetches are the clone fetches of any outcome; FetchP50 and FetchP95 are
	// the percentiles (nearest rank) of their duration, nil when Fetches is 0.
	Fetches  int
	FetchP50 *time.Duration
	FetchP95 *time.Duration
	// MaxSizeBytes is the largest clone after a fetch, nil when none was
	// measured.
	MaxSizeBytes *int64
	// TooLarge and Failed are the fetches with that outcome.
	TooLarge int
	Failed   int
	// APIErrors are the failed forge API requests.
	APIErrors int
}

// ForgeStats are the team's clone fetches and failed forge API requests of
// the window.
func ForgeStats(ctx context.Context, q Querier, team string, w StatsWindow) (ForgeFigures, error) {
	since := formatTime(w.Since)
	var out ForgeFigures
	var took []time.Duration
	err := eachRow(ctx, q, "forge stats", func(rows *sql.Rows) error {
		var outcome string
		var ms int64
		var size *int64
		if err := rows.Scan(&outcome, &ms, &size); err != nil {
			return err
		}
		took = append(took, time.Duration(ms)*time.Millisecond)
		switch outcome {
		case FetchTooLarge:
			out.TooLarge++
		case FetchFailed:
			out.Failed++
		}
		if size != nil && (out.MaxSizeBytes == nil || *size > *out.MaxSizeBytes) {
			out.MaxSizeBytes = size
		}
		return nil
	}, `SELECT outcome, duration_ms, size_bytes FROM fetches WHERE team_slug = ? AND created_at >= ?
		ORDER BY duration_ms`, team, since)
	if err != nil {
		return ForgeFigures{}, err
	}
	out.Fetches, out.FetchP50, out.FetchP95 = len(took), nearestRank(took, 50), nearestRank(took, 95)
	var apiErrors int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM forge_errors WHERE team_slug = ? AND created_at >= ?`,
		team, since).Scan(&apiErrors); err != nil {
		return ForgeFigures{}, fmt.Errorf("forge stats: %w", err)
	}
	out.APIErrors = apiErrors
	return out, nil
}

// nearestRank is the percentile of the sorted durations by nearest rank, the
// ceil(percent/100 * n)-th; nil for none. Whole numbers: 0.95 has no exact
// float, a rank on the edge could slip by one.
func nearestRank(sorted []time.Duration, percent int) *time.Duration {
	if len(sorted) == 0 {
		return nil
	}
	d := sorted[(percent*len(sorted)+99)/100-1]
	return &d
}

// eachRow runs query and calls read on every row; errors carry what.
func eachRow(ctx context.Context, q Querier, what string, read func(*sql.Rows) error, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := read(rows); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}
