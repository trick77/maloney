-- When a judged finding (critical or not_critical) was fixed, by which scan and
-- how that showed: gone, its file was gone or held none of its evidence lines
-- at the commit of a scan that started; not_found_again, a completed scan read
-- its file, changed since the finding was last seen, and did not find it. All
-- NULL while it is open, and again once a later scan finds it again. A repeat
-- row carries none of them: the row it repeats does. A muted finding is not
-- checked: the mute settles it, and must outlast the lines it was given on.
ALTER TABLE findings ADD COLUMN resolved_at TEXT;
ALTER TABLE findings ADD COLUMN resolved_scan_id INTEGER;
ALTER TABLE findings ADD COLUMN resolved_reason TEXT CHECK (resolved_reason IN ('gone', 'not_found_again'));

-- The git blob id of the finding's file at its scan's commit; NULL on a row
-- dropped in validation and on one stored before this column.
ALTER TABLE findings ADD COLUMN file_oid TEXT;

-- A judged row's repeats: what is reported, listed and muted is the flaw, the
-- row with the repeats naming it.
CREATE INDEX findings_repeat_idx ON findings (repeat_of) WHERE repeat_of IS NOT NULL;

-- Why the reviewer muted it, when the reply said so (`<phrase>: <reason>`):
-- free text without control characters, at most 500 characters.
ALTER TABLE mutes ADD COLUMN reason TEXT;
