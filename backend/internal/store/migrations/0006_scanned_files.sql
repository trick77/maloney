-- What the scans read: a file and the git blob id it had when a scan had read
-- it whole. Written in the transaction that moves the scan's cursor past the
-- file. A file a scan skipped has no row. A scan that starts removes the rows
-- of the files it is to read and of those the repository no longer has, so
-- that a file without a row is one still to read.
CREATE TABLE scanned_files (
    team_slug   TEXT NOT NULL,
    project_key TEXT NOT NULL,
    repo_slug   TEXT NOT NULL,
    path        TEXT NOT NULL,
    file_oid    TEXT NOT NULL,
    scan_id     INTEGER NOT NULL,
    scanned_at  TEXT NOT NULL,
    PRIMARY KEY (team_slug, project_key, repo_slug, path)
) STRICT;

-- The repository's files a scan left out as read before and unchanged; with
-- files_total, the ones it is to read, all it knew of.
ALTER TABLE scans ADD COLUMN files_unchanged INTEGER NOT NULL DEFAULT 0 CHECK (files_unchanged >= 0);
