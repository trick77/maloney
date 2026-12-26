package report

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/store"
)

// Reopened is the package Reopened on r's deps.
func (r *Reporter) Reopened(ctx context.Context, team *config.Team, project, repo string) (bool, error) {
	return Reopened(ctx, r.deps, team, project, repo)
}

// Reopened checks whether the repo's latest report PR, recorded declined,
// was reopened on the forge, and records it open again when so: a forge may
// send no webhook event for a reopen. Only a declined row is
// asked about (a merged or deleted PR cannot be reopened); reopened reports
// whether the row is open again. A PR the forge no longer has is not
// reopened. On an error the row is left as it is. The runner calls it before
// a repo without a live row is scanned, and Report runs the same check before
// it opens a PR, so a reopened PR is not joined by a second one.
func Reopened(ctx context.Context, d Deps, team *config.Team, project, repo string) (reopened bool, err error) {
	p, err := store.LatestPR(ctx, d.DB, team.Slug, project, repo)
	if err != nil || p == nil || p.State != store.PRDeclined || p.PRID == nil {
		return false, err
	}
	fg, err := d.Forge(team)
	if err != nil {
		return false, fmt.Errorf("reopen check of %s/%s: %w", project, repo, err)
	}
	log := d.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	clock := d.Clock
	if clock == nil {
		clock = SystemClock{}
	}
	r := &run{db: d.DB, fg: fg, clock: clock, team: team,
		log: log.With("team", team.Slug, "project", project, "repo", repo)}
	p, err = r.reopen(ctx, p)
	return p != nil, err
}

// reopen asks the forge for the state of p, the repo's latest PR row,
// recorded declined, and returns it recorded open again when the forge has
// the PR open; nil when it is still closed or gone. Any other row is nil
// without a question.
func (r *run) reopen(ctx context.Context, p *store.PR) (*store.PR, error) {
	if p == nil || p.State != store.PRDeclined || p.PRID == nil {
		return nil, nil
	}
	state, err := r.fg.PRState(ctx, p.Project, p.Repo, *p.PRID)
	if forge.Status(err) == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state of PR #%d: %w", *p.PRID, err)
	}
	if state != forge.PROpen {
		return nil, nil
	}
	if err := store.SetPRState(ctx, r.db, p.ID, store.PROpen, r.clock.Now()); err != nil {
		return nil, err
	}
	r.log.InfoContext(ctx, "report_pr_reopened", "pr", *p.PRID)
	p.State, p.ClosedAt = store.PROpen, nil
	return p, nil
}
