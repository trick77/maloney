-- When a judged finding (critical or not_critical) was fixed: the start of the
-- first scan at whose commit its file was gone or held none of its evidence
-- lines any more, and that scan. Both NULL while it is open, and again once a
-- later scan finds it again. A repeat row carries neither: the row it repeats
-- does. A muted finding is not checked: the mute settles it, and must outlast
-- the lines it was given on.
ALTER TABLE findings ADD COLUMN resolved_at TEXT;
ALTER TABLE findings ADD COLUMN resolved_scan_id INTEGER;
