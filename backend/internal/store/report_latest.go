package store

import "context"

// LatestPR is the repo's newest report PR row, whatever its state; nil when
// the repo never had one.
func LatestPR(ctx context.Context, q Querier, team, project, repo string) (*PR, error) {
	return getPR(ctx, q, prSelect+` WHERE team_slug = ? AND project_key = ? AND repo_slug = ?
		ORDER BY id DESC LIMIT 1`, team, project, repo)
}
