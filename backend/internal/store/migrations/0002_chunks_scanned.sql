-- The chunks of a scan the model answered (a call that succeeded and was
-- committed with its findings), held against the per-repo chunk cap. A chunk
-- of skipped or empty files makes no call and does not count, nor does a
-- failed call. A cursor reset to index 0 resets it too.
ALTER TABLE scans ADD COLUMN chunks_scanned INTEGER NOT NULL DEFAULT 0 CHECK (chunks_scanned >= 0);
