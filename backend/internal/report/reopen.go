package report

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// Reopened is the package Reopened on r's deps.
func (r *Reporter) Reopened(ctx context.Context, team *config.Team, project, repo string) (bool, error) {
	return Reopened(ctx, r.deps, team, project, repo)
}

// Reopened checks whether the repo's latest report PR, recorded declined,
// was reopened in Bitbucket, and records it open again when so: Bitbucket
// Data Center sends no webhook event for a reopen. Only a declined row is
// asked about (a merged or deleted PR cannot be reopened); reopened reports
// whether the row is open again. A PR Bitbucket no longer has is not
// reopened. On an error the row is left as it is. The runner calls it before
// a repo without a live row is scanned, so a reopened PR is not joined by a
// second one.
func Reopened(ctx context.Context, d Deps, team *config.Team, project, repo string) (reopened bool, err error) {
	p, err := store.LatestPR(ctx, d.DB, team.Slug, project, repo)
	if err != nil || p == nil || p.State != store.PRDeclined || p.PRID == nil {
		return false, err
	}
	bb, err := d.Bitbucket(team)
	if err != nil {
		return false, fmt.Errorf("reopen check of %s/%s: %w", project, repo, err)
	}
	state, err := bb.PRState(ctx, project, repo, *p.PRID)
	if bitbucket.Status(err) == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read state of PR #%d: %w", *p.PRID, err)
	}
	if state != "OPEN" {
		return false, nil
	}
	clock := d.Clock
	if clock == nil {
		clock = SystemClock{}
	}
	if err := store.SetPRState(ctx, d.DB, p.ID, store.PROpen, clock.Now()); err != nil {
		return false, err
	}
	log := d.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	log.InfoContext(ctx, "report_pr_reopened", "team", team.Slug, "project", project, "repo", repo, "pr", *p.PRID)
	return true, nil
}
