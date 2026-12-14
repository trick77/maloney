-- The daily per-team security scan: a team's repos are scanned in chunks
-- against a per-day call budget, a judge rates the findings, critical ones
-- are reported in a PR with one comment per finding.
--
-- Every table is STRICT. Timestamps are RFC 3339 UTC text, a scan day is
-- 'YYYY-MM-DD' in the process's local time, lists are JSON arrays of strings,
-- booleans are 0/1. The *_id columns that name another row carry no foreign
-- key: insert order stays free and no row's delete is blocked by another.

-- One row per team and scan day: the row IS the daily limit. claimed_at by
-- the first scheduler tick of the day; finished_at set once. scan_id is the
-- scan worked on last that day. The calls taken against the day's budget are
-- counted in calls (kinds profile and scan), never kept here: one ledger.
CREATE TABLE days (
    team_slug   TEXT NOT NULL,
    day         TEXT NOT NULL CHECK (day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    claimed_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    finished_at TEXT,
    outcome     TEXT,
    scan_id     INTEGER,
    PRIMARY KEY (team_slug, day)
) STRICT;

-- One scan of one repo at one commit, worked through over days in chunks.
-- next_index/next_line is where the next chunk starts. Files are not scanned
-- in path order but entry points first, each with the files it imports; that
-- order is recomputed deterministically from the tree at commit_id, so the
-- cursor is a position in it: the index of the file, then the line inside
-- it. repo_profile is the repository profile a model call produced at the
-- scan's start (frameworks, how auth is enforced, central sanitizers), JSON;
-- NULL until then. It is context for every scan and judge prompt of this
-- scan, never evidence. status too_large: the repo is over the clone size
-- limit; the row is written and closed with it at once, nothing scanned.
CREATE TABLE scans (
    id              INTEGER PRIMARY KEY,
    team_slug       TEXT NOT NULL,
    project_key     TEXT NOT NULL,
    repo_slug       TEXT NOT NULL,
    branch          TEXT NOT NULL,
    commit_id       TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('running', 'completed', 'abandoned', 'too_large')),
    end_reason      TEXT,
    repo_profile    TEXT,
    next_index      INTEGER NOT NULL DEFAULT 0 CHECK (next_index >= 0),
    next_line       INTEGER NOT NULL DEFAULT 0,
    -- The hash of the order the cursor counts in. The order also depends on
    -- pattern tables in code, so a release can change it mid-scan: a scan
    -- whose recomputed order hashes differently restarts from index 0.
    order_hash      TEXT NOT NULL DEFAULT '',
    files_total     INTEGER NOT NULL DEFAULT 0,
    files_scanned   INTEGER NOT NULL DEFAULT 0,
    files_skipped   INTEGER NOT NULL DEFAULT 0,
    -- Failures in a row at the cursor (a clone, a read, a model call); an
    -- advanced cursor resets it.
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    started_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    finished_at     TEXT,
    -- Set once a completed scan's report went through with every critical
    -- finding posted at least once. NULL on a completed scan: the report
    -- failed or was cut off, and the runner retries it.
    reported_at     TEXT
) STRICT;

-- At most one running scan per team.
CREATE UNIQUE INDEX scans_running_idx ON scans (team_slug) WHERE status = 'running';
-- The last scan per repo of a team (rotation, unchanged-head skip).
CREATE INDEX scans_repo_idx ON scans (team_slug, project_key, repo_slug, started_at);

-- One row per model call: the repository profile, a scan chunk, a judge
-- round. The only ledger of the scan's cost. profile here is the llmwire
-- profile id the call ran on, not the repository profile (scans.repo_profile).
-- round is the judge round within a chunk (1..3) for kind judge, 0 otherwise.
CREATE TABLE calls (
    id                        INTEGER PRIMARY KEY,
    team_slug                 TEXT NOT NULL,
    project_key               TEXT NOT NULL,
    repo_slug                 TEXT NOT NULL,
    scan_id                   INTEGER,
    day                       TEXT NOT NULL CHECK (day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    kind                      TEXT NOT NULL CHECK (kind IN ('profile', 'scan', 'judge')),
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

CREATE INDEX calls_team_idx ON calls (team_slug, created_at);
CREATE INDEX calls_created_idx ON calls (created_at);
-- The day's budget count and the status page's per-day sums.
CREATE INDEX calls_day_idx ON calls (team_slug, day);

-- The PR a scan reports its critical findings in. pr_id is NULL while
-- opening (the row is written before Bitbucket is asked).
CREATE TABLE prs (
    id          INTEGER PRIMARY KEY,
    team_slug   TEXT NOT NULL,
    project_key TEXT NOT NULL,
    repo_slug   TEXT NOT NULL,
    branch      TEXT NOT NULL,
    commit_id   TEXT NOT NULL,
    pr_id       INTEGER,
    state       TEXT NOT NULL CHECK (state IN ('opening', 'open', 'declined', 'merged', 'deleted')),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    closed_at   TEXT
) STRICT;

-- One live report PR per repo. team_slug is part of the key: two teams may
-- sit on different Bitbucket servers with the same project and repo names.
CREATE UNIQUE INDEX prs_live_idx ON prs (team_slug, project_key, repo_slug) WHERE state IN ('opening', 'open');
CREATE INDEX prs_pr_idx ON prs (team_slug, project_key, repo_slug, pr_id);

-- Every finding a scan chunk returned, kept whatever became of it.
-- status: dropped_validation (blunt validation refused it), repeat
-- (overlaps an earlier judged one, whose verdict it inherits via
-- repeat_of), unjudged (waits for the judge), judged_dropped, not_critical,
-- critical, muted (matches a mute). evidence holds the quoted lines,
-- evidence_hashes the hashes of those lines (a JSON array). A finding's
-- identity is overlap: same team, project, repo and file, and at least one
-- shared evidence line hash. It dedupes inside one answer, finds a finding
-- already in the open PR and matches mutes. fingerprint is the exact
-- fingerprint, kept as data, not identity. related holds the names of other
-- files or symbols the scan said are needed to follow the flaw (a JSON
-- array): model text, only ever resolved against the scanned tree, so a
-- judge run on a later day shows the same neighbours. judge_reason and proof
-- are the judge's. scan_pr_id/comment_id/reported_at are set when it is
-- reported: scan_pr_id is the prs row (prs.id, not Bitbucket's PR id),
-- comment_id the Bitbucket comment holding it. A finding whose PR closed is
-- reported again, and relinked, in the scan's next PR.
CREATE TABLE findings (
    id              INTEGER PRIMARY KEY,
    scan_id         INTEGER NOT NULL,
    team_slug       TEXT NOT NULL,
    project_key     TEXT NOT NULL,
    repo_slug       TEXT NOT NULL,
    day             TEXT NOT NULL CHECK (day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    file            TEXT NOT NULL,
    line            INTEGER NOT NULL,
    end_line        INTEGER NOT NULL,
    category        TEXT NOT NULL,
    headline        TEXT NOT NULL,
    explanation     TEXT NOT NULL,
    attack          TEXT NOT NULL,
    evidence        TEXT NOT NULL DEFAULT '[]' CHECK (json_type(evidence) = 'array'),
    evidence_hashes TEXT NOT NULL DEFAULT '[]' CHECK (json_type(evidence_hashes) = 'array'),
    related         TEXT NOT NULL DEFAULT '[]' CHECK (json_type(related) = 'array'),
    fingerprint     TEXT NOT NULL,
    has_secret      INTEGER NOT NULL DEFAULT 0 CHECK (has_secret IN (0, 1)),
    status          TEXT NOT NULL CHECK (status IN
        ('dropped_validation', 'repeat', 'unjudged', 'judged_dropped', 'not_critical', 'critical', 'muted')),
    drop_reason     TEXT,
    judge_reason    TEXT,
    proof           TEXT NOT NULL DEFAULT '[]' CHECK (json_type(proof) = 'array'),
    repeat_of       INTEGER,
    scan_pr_id      INTEGER,
    comment_id      INTEGER,
    reported_at     TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) STRICT;

-- The overlap lookup: candidates in the same repo and file, then the
-- evidence_hashes compared.
CREATE INDEX findings_repo_file_idx ON findings (team_slug, project_key, repo_slug, file);
CREATE INDEX findings_scan_idx ON findings (scan_id);
CREATE INDEX findings_team_idx ON findings (team_slug, created_at);
-- The webhook's lookup of a finding by its PR and comment.
CREATE INDEX findings_pr_idx ON findings (scan_pr_id, comment_id);

-- A finding someone in the report PR marked a false positive, by replying
-- the fixed phrase under its comment. A mute matches a later finding in the
-- same repo and file that shares at least one evidence line hash
-- (evidence_hashes, a JSON array). finding_id is the finding answered, whose
-- status turns muted with it; pr_id is the Bitbucket PR, comment_id the
-- Bitbucket comment of the reply that muted it; muted_by the replier's
-- Bitbucket user slug.
CREATE TABLE mutes (
    id              INTEGER PRIMARY KEY,
    team_slug       TEXT NOT NULL,
    project_key     TEXT NOT NULL,
    repo_slug       TEXT NOT NULL,
    file            TEXT NOT NULL,
    evidence_hashes TEXT NOT NULL CHECK (json_type(evidence_hashes) = 'array'),
    finding_id      INTEGER NOT NULL,
    pr_id           INTEGER NOT NULL,
    comment_id      INTEGER NOT NULL,
    muted_by        TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) STRICT;

-- A finding's comment is muted once.
CREATE UNIQUE INDEX mutes_finding_idx ON mutes (finding_id);
CREATE INDEX mutes_repo_file_idx ON mutes (team_slug, project_key, repo_slug, file);

-- One notice per comment thread on a report PR: the bot answers there once.
CREATE TABLE notices (
    team_slug       TEXT NOT NULL,
    project_key     TEXT NOT NULL,
    repo_slug       TEXT NOT NULL,
    pr_id           INTEGER NOT NULL,
    root_comment_id INTEGER NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (team_slug, project_key, repo_slug, pr_id, root_comment_id)
) STRICT;

-- Projects and repos a team claimed through POST /onboard, on top of the
-- projects its teams.yaml block lists. server is the team's bitbucket.url at
-- claim time: a project key is unique per Bitbucket server only. repo_slug ''
-- is the whole project (one project webhook), so the unique index covers it
-- too (NULLs would never collide). claimed_by is who claimed it
-- ('team:<slug>').
CREATE TABLE claims (
    id          INTEGER PRIMARY KEY,
    team_slug   TEXT NOT NULL,
    server      TEXT NOT NULL CHECK (server <> ''),
    project_key TEXT NOT NULL CHECK (project_key <> ''),
    repo_slug   TEXT NOT NULL DEFAULT '',
    claimed_by  TEXT NOT NULL,
    claimed_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) STRICT;

-- A project or a repo has one holder per server. Project keys and repo slugs
-- compare case-insensitively, as Bitbucket's do. The overlap the index cannot
-- express, a whole project against another team's repo claims on it (and the
-- reverse), is checked inside the write transaction (BEGIN IMMEDIATE, the
-- driver's default), which serializes concurrent claims.
CREATE UNIQUE INDEX claims_target_idx ON claims (server, project_key COLLATE NOCASE, repo_slug COLLATE NOCASE);
CREATE INDEX claims_team_idx ON claims (team_slug);
