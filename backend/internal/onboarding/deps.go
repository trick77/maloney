package onboarding

import (
	"context"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
)

// AdminClient is Bitbucket on the team admin's own token: everything that
// writes, plus the webhook listings that double as the admin-rights proof.
type AdminClient interface {
	ListWebhooks(ctx context.Context, project, repo string) ([]map[string]any, error)
	CreateWebhook(ctx context.Context, project, repo string, body bitbucket.Webhook) (*bitbucket.Webhook, error)
	UpdateWebhook(ctx context.Context, project, repo string, webhookID int, body bitbucket.Webhook) (*bitbucket.Webhook, error)
	DeleteWebhook(ctx context.Context, project, repo string, webhookID int) error
	GrantUserPermission(ctx context.Context, project, repo, username, permission string) error
	// UserPermissionOn reads the bot's effective permission on a target. On
	// the ADMIN client, not the bot's: reading another user's permissions
	// needs admin rights there, which the caller's token has and the bot's
	// deliberately does not.
	UserPermissionOn(ctx context.Context, project, repo, username string) (bitbucket.UserPermission, error)
	ListProjectRepos(ctx context.Context, project string) ([]forge.Repo, error)
}

// BotClient is Bitbucket on the team's bot account, used for one thing only:
// proving the bot can reach a target at all.
type BotClient interface {
	GetProject(ctx context.Context, project string) error
	RepoInfo(ctx context.Context, project, repo string) (forge.Repo, error)
	BotUsername() string
}

// ClaimStore is the claims and scan-data side of the store, as the two
// orchestrators in claims.go use it. A team's claims add to its teams.yaml
// projects (Union); the store sees only the claims.
//
// The table behind it:
//
//	-- Projects and repos a team claimed through POST /onboard, on top of the
//	-- projects its teams.yaml block lists. server is the team's
//	-- bitbucket.url: a project key is unique per Bitbucket server only.
//	-- repo_slug '' is the whole project (one project webhook), so the unique
//	-- index covers it too (NULLs would never collide). claimed_by is who
//	-- claimed it ('team:<slug>').
//	CREATE TABLE claims (
//	    id          INTEGER PRIMARY KEY,
//	    team_slug   TEXT NOT NULL,
//	    server      TEXT NOT NULL,
//	    project_key TEXT NOT NULL,
//	    repo_slug   TEXT NOT NULL DEFAULT '',
//	    claimed_by  TEXT NOT NULL,
//	    claimed_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
//	) STRICT;
//
//	-- A project or a repo has one holder per server. Project keys compare
//	-- case-insensitively, as Bitbucket's do. The overlap the index cannot
//	-- express, a whole project against another team's repo claims on it (and
//	-- the reverse), is checked inside the write transaction (BEGIN
//	-- IMMEDIATE), which serializes concurrent claims.
//	CREATE UNIQUE INDEX claims_target_idx ON claims (server, project_key COLLATE NOCASE, repo_slug);
//	CREATE INDEX claims_team_idx ON claims (team_slug);
type ClaimStore interface {
	// AddClaims claims scopes for the team on server. All or nothing: an
	// overlap with another team's claim on the same server returns
	// *ClaimConflict and writes nothing. Returns the targets that are new
	// (`KEY` or `KEY/repo`): a repo already covered by the team's own
	// whole-project claim is not new, a whole-project claim replaces the
	// team's own repo claims on that project.
	AddClaims(ctx context.Context, teamSlug, server string, scopes []config.ProjectScope, claimedBy string) ([]string, error)
	// Unclaim gives targets up in one transaction: it drops the team's
	// claims on server named in drop (a whole-project scope drops the project
	// claim and the team's repo claims on it), then purges the team's scan
	// data on each of purge: its rows in scans, findings, mutes, prs and
	// notices. calls stays: it is the cost ledger. The team guard keeps a
	// team from purging what another team wrote on a project that changed
	// hands. Returns what was dropped and the scans deleted per purge
	// target, in purge's order.
	Unclaim(ctx context.Context, teamSlug, server string, drop []config.ProjectScope, purge []Target) ([]string, []int, error)
	// ClaimsOn returns the team's claims on server (its current
	// bitbucket.url): whole projects first, repo claims grouped per project,
	// both in first-claimed order. Claims made on another server are inert.
	ClaimsOn(ctx context.Context, teamSlug, server string) ([]config.ProjectScope, error)
	// CountScans is the number of scans Unclaim would purge on the target
	// (repoSlug "" = the whole project), for a dry run.
	CountScans(ctx context.Context, teamSlug, projectKey, repoSlug string) (int, error)
}
