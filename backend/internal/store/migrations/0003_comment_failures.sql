-- The times posting the finding's comment was refused by Bitbucket as a bad
-- request (a 4xx other than 401, 403, 408 and 429). At
-- store.MaxCommentFailures the finding is given up: no longer posted, and no
-- longer keeping its scan's report unsettled.
ALTER TABLE findings ADD COLUMN comment_failures INTEGER NOT NULL DEFAULT 0 CHECK (comment_failures >= 0);
