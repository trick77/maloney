-- When a judged finding (critical or not_critical) was fixed: the start of the
-- first scan at whose commit its file was gone or held none of its evidence
-- lines any more, and that scan. Both NULL while it is open, and again once a
-- later scan finds it again. A repeat row carries neither: the row it repeats
-- does. A muted finding is not checked: the mute settles it, and must outlast
-- the lines it was given on.
ALTER TABLE findings ADD COLUMN resolved_at TEXT;
ALTER TABLE findings ADD COLUMN resolved_scan_id INTEGER;

-- A judged row's repeats: what is reported, listed and muted is the flaw, the
-- row with the repeats naming it.
CREATE INDEX findings_repeat_idx ON findings (repeat_of) WHERE repeat_of IS NOT NULL;

-- Why the reviewer muted it, when the reply said so (`<phrase>: <reason>`):
-- free text without control characters, at most 500 characters.
ALTER TABLE mutes ADD COLUMN reason TEXT;
