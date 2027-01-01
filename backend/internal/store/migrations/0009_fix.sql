-- The call kind fix. SQLite cannot alter a CHECK, so the table is rebuilt:
-- same columns, same order, every row with its id. No foreign key names it.
--
-- One row per model call: the repository profile, a scan chunk, a judge
-- round, a fix. The only ledger of the scan's cost. profile here is the
-- llmwire profile id the call ran on, not the repository profile
-- (scans.repo_profile). round is the judge round within a chunk (1..3) for
-- kind judge, 0 otherwise. kind fix is the patch proposal for one critical
-- finding, round 0.
CREATE TABLE calls_new (
    id                        INTEGER PRIMARY KEY,
    team_slug                 TEXT NOT NULL,
    project_key               TEXT NOT NULL,
    repo_slug                 TEXT NOT NULL,
    scan_id                   INTEGER,
    day                       TEXT NOT NULL CHECK (day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    kind                      TEXT NOT NULL CHECK (kind IN ('profile', 'scan', 'judge', 'fix')),
    outcome                   TEXT NOT NULL,
    round                     INTEGER NOT NULL DEFAULT 0 CHECK (round >= 0),
    profile                   TEXT,
    model                     TEXT,
    deployment                TEXT,
    reasoning_sent            TEXT,
    finish_reason             TEXT,
    call_id                   TEXT,
    litellm_version           TEXT,
    input_tokens              INTEGER,
    input_uncached_tokens     INTEGER,
    cache_read_tokens         INTEGER,
    cache_write_tokens        INTEGER,
    output_tokens             INTEGER,
    reasoning_tokens          INTEGER,
    -- Cost in nano-USD; NULL is unpriced, never zero.
    cost_nano_usd             INTEGER,
    cost_input_nano_usd       INTEGER,
    cost_cache_read_nano_usd  INTEGER,
    cost_cache_write_nano_usd INTEGER,
    cost_output_nano_usd      INTEGER,
    cost_reasoning_nano_usd   INTEGER,
    cost_tool_usage_nano_usd  INTEGER,
    key_spend_nano_usd        INTEGER,
    headers_ms                INTEGER,
    total_ms                  INTEGER,
    warnings                  TEXT NOT NULL DEFAULT '[]' CHECK (json_type(warnings) = 'array'),
    created_at                TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) STRICT;

INSERT INTO calls_new (id, team_slug, project_key, repo_slug, scan_id, day, kind, outcome, round,
       profile, model, deployment, reasoning_sent, finish_reason, call_id, litellm_version,
       input_tokens, input_uncached_tokens, cache_read_tokens, cache_write_tokens, output_tokens, reasoning_tokens,
       cost_nano_usd, cost_input_nano_usd, cost_cache_read_nano_usd, cost_cache_write_nano_usd,
       cost_output_nano_usd, cost_reasoning_nano_usd, cost_tool_usage_nano_usd, key_spend_nano_usd,
       headers_ms, total_ms, warnings, created_at)
SELECT id, team_slug, project_key, repo_slug, scan_id, day, kind, outcome, round,
       profile, model, deployment, reasoning_sent, finish_reason, call_id, litellm_version,
       input_tokens, input_uncached_tokens, cache_read_tokens, cache_write_tokens, output_tokens, reasoning_tokens,
       cost_nano_usd, cost_input_nano_usd, cost_cache_read_nano_usd, cost_cache_write_nano_usd,
       cost_output_nano_usd, cost_reasoning_nano_usd, cost_tool_usage_nano_usd, key_spend_nano_usd,
       headers_ms, total_ms, warnings, created_at
FROM calls;

DROP TABLE calls;
ALTER TABLE calls_new RENAME TO calls;

CREATE INDEX calls_team_idx ON calls (team_slug, created_at);
CREATE INDEX calls_created_idx ON calls (created_at);
-- The day's budget count and the status page's per-day sums.
CREATE INDEX calls_day_idx ON calls (team_slug, day);

-- The patch proposal a model wrote for a critical finding at the end of its
-- scan. fix_status NULL: never asked. fix_line, fix_end_line (the lines to
-- replace) and fix_replacement only with proposed, fix_hint (what to do, in
-- words) with proposed or hint_only. fix_reason says why there is less than a
-- proposal: a validation reason, a call outcome, or for skipped fix_limit,
-- day_cost_limit, model_unavailable, unreadable or too_large; or
-- comment_rejected, when the forge refused the comment that carried it.
ALTER TABLE findings ADD COLUMN fix_status TEXT
    CHECK (fix_status IN ('proposed', 'hint_only', 'none', 'failed', 'skipped'));
ALTER TABLE findings ADD COLUMN fix_reason TEXT;
ALTER TABLE findings ADD COLUMN fix_line INTEGER;
ALTER TABLE findings ADD COLUMN fix_end_line INTEGER;
ALTER TABLE findings ADD COLUMN fix_replacement TEXT;
ALTER TABLE findings ADD COLUMN fix_hint TEXT;
