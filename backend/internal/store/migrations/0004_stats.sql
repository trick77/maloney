-- The history of a report PR: one row per change of prs.state, written in the
-- transaction that changes it. pr_row_id is the prs row (prs.id, not the
-- forge's PR id). open after a closed state is a reopen. Rows for the PRs
-- from before this table are filled in below from what prs still knows:
-- their earlier reopens are unknown.
CREATE TABLE pr_events (
    id          INTEGER PRIMARY KEY,
    pr_row_id   INTEGER NOT NULL,
    team_slug   TEXT NOT NULL,
    project_key TEXT NOT NULL,
    repo_slug   TEXT NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('opening', 'open', 'declined', 'merged', 'deleted')),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) STRICT;

CREATE INDEX pr_events_team_idx ON pr_events (team_slug, created_at);
CREATE INDEX pr_events_pr_idx ON pr_events (pr_row_id, id);

INSERT INTO pr_events (pr_row_id, team_slug, project_key, repo_slug, state, created_at)
SELECT id, team_slug, project_key, repo_slug, CASE WHEN pr_id IS NULL THEN 'opening' ELSE 'open' END, created_at
FROM prs ORDER BY id;

INSERT INTO pr_events (pr_row_id, team_slug, project_key, repo_slug, state, created_at)
SELECT id, team_slug, project_key, repo_slug, state, coalesce(closed_at, created_at)
FROM prs WHERE state IN ('declined', 'merged', 'deleted') ORDER BY id;

-- One row per clone fetch of a repo. scan_id is NULL when the fetch led to no
-- scan row. size_bytes is the clone's size after the fetch, NULL when it was
-- not measured (the clone was removed).
CREATE TABLE fetches (
    id          INTEGER PRIMARY KEY,
    team_slug   TEXT NOT NULL,
    project_key TEXT NOT NULL,
    repo_slug   TEXT NOT NULL,
    scan_id     INTEGER,
    outcome     TEXT NOT NULL CHECK (outcome IN ('ok', 'too_large', 'failed')),
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    size_bytes  INTEGER CHECK (size_bytes >= 0),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) STRICT;

CREATE INDEX fetches_team_idx ON fetches (team_slug, created_at);

-- One row per failed forge API request. scan_id is NULL for a request outside
-- a scan (webhook, onboarding). status is the HTTP status, 0 a transport
-- error with no response. No path and no body: they name repos, users and
-- code, and only the count per status is wanted.
CREATE TABLE forge_errors (
    id         INTEGER PRIMARY KEY,
    team_slug  TEXT NOT NULL,
    scan_id    INTEGER,
    method     TEXT NOT NULL,
    status     INTEGER NOT NULL CHECK (status >= 0),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) STRICT;

CREATE INDEX forge_errors_team_idx ON forge_errors (team_slug, created_at);
