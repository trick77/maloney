-- A third way a judged finding shows as fixed: judge_cleared, a completed scan
-- read its file, changed since the finding was last seen, did not find it
-- again, and the judge, shown the code as it is now, dropped it.
-- not_found_again, the same without asking the judge, is no longer written; it
-- stays allowed for the rows that carry it.
--
-- SQLite cannot alter a CHECK: the column is replaced by one with the wider
-- set, its values copied.
ALTER TABLE findings ADD COLUMN resolved_reason_new TEXT
    CHECK (resolved_reason_new IN ('gone', 'not_found_again', 'judge_cleared'));
UPDATE findings SET resolved_reason_new = resolved_reason WHERE resolved_reason IS NOT NULL;
ALTER TABLE findings DROP COLUMN resolved_reason;
ALTER TABLE findings RENAME COLUMN resolved_reason_new TO resolved_reason;
