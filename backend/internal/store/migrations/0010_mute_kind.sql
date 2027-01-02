-- What the muting reply said of the finding: false_positive, it is none;
-- accepted_risk, it is real and the team lives with it, which always has a
-- reason. Both silence it alike. Every mute before this column was given as a
-- false positive.
ALTER TABLE mutes ADD COLUMN kind TEXT NOT NULL DEFAULT 'false_positive'
    CHECK (kind IN ('false_positive', 'accepted_risk'));
