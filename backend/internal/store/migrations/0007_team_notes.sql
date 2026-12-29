-- 1 when the repository had team notes (.maloney/context.md) at the scan's
-- commit. Their text is never stored: it may hold anything.
ALTER TABLE scans ADD COLUMN team_notes INTEGER NOT NULL DEFAULT 0 CHECK (team_notes IN (0, 1));
