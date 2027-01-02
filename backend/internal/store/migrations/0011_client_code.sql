-- The repositories found to hold client code alone when their first scan's turn
-- came, put behind the team's other repositories without a scan. Written once,
-- before any scan; of no use after the first.
CREATE TABLE client_only_repos (
    team_slug   TEXT NOT NULL,
    project_key TEXT NOT NULL,
    repo_slug   TEXT NOT NULL,
    seen_at     TEXT NOT NULL,
    PRIMARY KEY (team_slug, project_key, repo_slug)
) STRICT;

-- The repository's client files without a risky pattern, which the scan leaves
-- out: neither in files_total nor in files_unchanged.
ALTER TABLE scans ADD COLUMN files_client_unread INTEGER NOT NULL DEFAULT 0 CHECK (files_client_unread >= 0);

-- Such files the scan may read all the same, for a finding in them: a JSON array
-- of paths, NULL for none.
ALTER TABLE scans ADD COLUMN quiet_files TEXT;
