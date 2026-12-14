package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/trick77/maloney/internal/llm"
)

// Querier is what the store functions run on: a *sql.DB or a *sql.Tx.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// CallSite is where a model call belongs: the team, the repo, the scan,
// the scan day, the kind (CallProfile, CallScan, CallJudge) and the judge
// round (0 for any other kind).
type CallSite struct {
	TeamSlug string
	Project  string
	Repo     string
	ScanID   *int64
	Day      string
	Kind     string
	Round    int
}

// CallOf is the calls row of one model call. A call that never answered
// gets a NULL profile, so an unpriced row (profile set, cost NULL) is told
// apart from one the endpoint never reported on. Empty strings are NULL.
func CallOf(site CallSite, outcome llm.Outcome, cost llm.CallCost) Call {
	c := Call{
		TeamSlug:              site.TeamSlug,
		Project:               site.Project,
		Repo:                  site.Repo,
		ScanID:                site.ScanID,
		Day:                   site.Day,
		Kind:                  site.Kind,
		Outcome:               outcome.String(),
		Round:                 site.Round,
		Model:                 nonEmpty(cost.Model),
		Deployment:            nonEmpty(cost.Deployment),
		ReasoningSent:         nonEmpty(cost.ReasoningSent),
		FinishReason:          nonEmpty(cost.FinishReason),
		CallID:                nonEmpty(cost.CallID),
		LiteLLMVersion:        nonEmpty(cost.GatewayVersion),
		InputTokens:           cost.InputTokens,
		InputUncachedTokens:   cost.InputUncachedTokens,
		CacheReadTokens:       cost.CacheReadTokens,
		CacheWriteTokens:      cost.CacheWriteTokens,
		OutputTokens:          cost.OutputTokens,
		ReasoningTokens:       cost.ReasoningTokens,
		CostNanoUSD:           cost.NanoUSD,
		CostInputNanoUSD:      cost.CostInputNanoUSD,
		CostCacheReadNanoUSD:  cost.CostCacheReadNanoUSD,
		CostCacheWriteNanoUSD: cost.CostCacheWriteNanoUSD,
		CostOutputNanoUSD:     cost.CostOutputNanoUSD,
		CostReasoningNanoUSD:  cost.CostReasoningNanoUSD,
		CostToolUsageNanoUSD:  cost.CostToolUsageNanoUSD,
		KeySpendNanoUSD:       cost.KeySpendNanoUSD,
		HeadersMS:             millis(cost.Headers),
		TotalMS:               millis(cost.Total),
		Warnings:              cost.Warnings,
	}
	if cost.Answered {
		c.Profile = nonEmpty(cost.Profile)
	}
	return c
}

// InsertCall records one model call, the only ledger of its cost, and
// returns the row's id.
func InsertCall(ctx context.Context, q Querier, c Call) (int64, error) {
	warnings, err := jsonList(c.Warnings)
	if err != nil {
		return 0, err
	}
	res, err := q.ExecContext(ctx, `
		INSERT INTO calls (team_slug, project_key, repo_slug, scan_id, day, kind, outcome, round,
		       profile, model, deployment, reasoning_sent, finish_reason, call_id, litellm_version,
		       input_tokens, input_uncached_tokens, cache_read_tokens, cache_write_tokens, output_tokens, reasoning_tokens,
		       cost_nano_usd, cost_input_nano_usd, cost_cache_read_nano_usd, cost_cache_write_nano_usd,
		       cost_output_nano_usd, cost_reasoning_nano_usd, cost_tool_usage_nano_usd, key_spend_nano_usd,
		       headers_ms, total_ms, warnings)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.TeamSlug, c.Project, c.Repo, c.ScanID, c.Day, c.Kind, c.Outcome, c.Round,
		c.Profile, c.Model, c.Deployment, c.ReasoningSent, c.FinishReason, c.CallID, c.LiteLLMVersion,
		c.InputTokens, c.InputUncachedTokens, c.CacheReadTokens, c.CacheWriteTokens, c.OutputTokens, c.ReasoningTokens,
		c.CostNanoUSD, c.CostInputNanoUSD, c.CostCacheReadNanoUSD, c.CostCacheWriteNanoUSD,
		c.CostOutputNanoUSD, c.CostReasoningNanoUSD, c.CostToolUsageNanoUSD, c.KeySpendNanoUSD,
		c.HeadersMS, c.TotalMS, warnings)
	if err != nil {
		return 0, fmt.Errorf("insert call: %w", err)
	}
	return res.LastInsertId()
}

// nonEmpty is s as a nullable column: nil for "".
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// millis is a duration as a nullable millisecond column: nil when not
// measured.
func millis(d time.Duration) *int64 {
	if d <= 0 {
		return nil
	}
	ms := d.Milliseconds()
	return &ms
}

// jsonList is a list column's value: a JSON array, [] for nil.
func jsonList(ss []string) (string, error) {
	if ss == nil {
		ss = []string{}
	}
	b, err := json.Marshal(ss)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// parseList reads a list column.
func parseList(column, raw string) ([]string, error) {
	out := []string{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("%s: %w", column, err)
	}
	return out, nil
}

// parseTime reads a timestamp column: RFC 3339 UTC text, which the driver
// does not scan into a time.Time.
func parseTime(column, raw string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: %w", column, err)
	}
	return t, nil
}

// parseTimePtr is parseTime for a nullable column.
func parseTimePtr(column string, raw *string) (*time.Time, error) {
	if raw == nil {
		return nil, nil
	}
	t, err := parseTime(column, *raw)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
