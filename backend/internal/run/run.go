// Package run is the daily scan: one loop per team with the security scan
// on, a scan day starting at BACKEND_SCAN_DAY_START local time, the team's
// repos tried in rotation until the day's model calls are used up.
//
// A day is claimed once (store.ClaimDay) and finished once (store.FinishDay),
// so a restart neither repeats a finished day nor loses an unfinished one: the
// next start resumes it, and the team's running scan with it. A team has at
// most one running scan; it is always worked before a new repo is picked.
package run

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	kitrun "github.com/trick77/ship/kit/run"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
	"github.com/trick77/maloney/internal/tokens"
)

// Forge is what the runner reads from a team's forge on its bot account, the
// part of forge.Client it uses.
type Forge interface {
	ListProjectRepos(ctx context.Context, project string) ([]forge.Repo, error)
	RepoInfo(ctx context.Context, project, repo string) (forge.Repo, error)
	// DefaultBranch is a ref id (refs/heads/main).
	DefaultBranch(ctx context.Context, project, repo string) (string, error)
	BranchHead(ctx context.Context, project, repo, branch string) (commit string, found bool, err error)
	// ChangedPaths are the paths changed between two commits, either way
	// round.
	ChangedPaths(ctx context.Context, project, repo, a, b string) ([]string, error)
	// GitAuthHeader is what git sends as Authorization. A secret.
	GitAuthHeader() string
}

var _ Forge = forge.Client(nil)

// ForgeFactory builds a team's forge client, once per scan day.
type ForgeFactory func(team *config.Team) (Forge, error)

// ModelFactory builds a team's model client, once per scan day: an
// *llm.Client on the team's model, reasoning level and key.
type ModelFactory func(team *config.Team) (scan.Asker, error)

// Reporter reports a completed scan (its critical findings, as a PR) and
// says what it did: whether it opened a PR (one of the day's repos) and how
// many findings the comment cap left for the next PR. mayOpen, when not nil,
// is asked right before it would open a new PR (report.Gate); false opens
// none. An error is logged; it never fails the day.
type Reporter interface {
	Report(ctx context.Context, team *config.Team, scanID int64, mayOpen report.Gate) (report.Result, error)
}

// Settler is a Reporter that can settle a repo's live report PR against
// the forge (*report.Reporter is one): its row closed when the PR was
// declined, merged or is gone; live reports whether one is left. A Reporter
// that is no Settler leaves the row to the webhook and the next report.
type Settler interface {
	Settle(ctx context.Context, team *config.Team, project, repo string) (live bool, err error)
}

// Reopener is a Reporter that can find a repo's declined report PR reopened
// on the forge (*report.Reporter is one), which may send no webhook event
// for a reopen: the row is recorded open again and reopened is true. A Reporter
// that is no Reopener leaves a reopened PR unseen, and the repo's next scan
// may open a second one beside it.
type Reopener interface {
	Reopened(ctx context.Context, team *config.Team, project, repo string) (reopened bool, err error)
}

// Deps is what a Runner works with.
type Deps struct {
	DB *sql.DB
	// Teams are the enabled teams; those with SecurityScan off get no loop.
	Teams []*config.Team
	Scan  config.Scan
	// Git fetches into and reads the clones (<DataDir>/clones).
	Git   *gitrepo.Client
	Forge ForgeFactory
	Model ModelFactory
	// Reporter is told of every completed scan but a scan-only team's
	// (config.Team.ScanOnly); nil reports nothing.
	Reporter Reporter
	// Log is written with a ctx carrying team= (logging.With); nil discards.
	Log *slog.Logger
	// Now is the clock; nil is time.Now. The scan day starts in its location.
	Now func() time.Time
	// Sleep waits d or until ctx ends, reporting whether d passed; nil is
	// kit's run.Sleep.
	Sleep func(ctx context.Context, d time.Duration) bool
	// Count counts tokens; nil is the tiktoken counter (tokens.New).
	Count func(string) int
}

// Runner runs the daily scan of every team.
type Runner struct {
	d     Deps
	log   *slog.Logger
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) bool
	count func(string) int
	locks *keyedLocks
	// known is each team's repo list as its last scan day listed it, for
	// the status page (Repos, Unlisted).
	knownMu sync.Mutex
	known   map[string]listing
	// judge is scan.Judge; tests replace it.
	judge func(ctx context.Context, deps scan.JudgeDeps, req scan.JudgeRequest) scan.JudgeRun
}

// New builds a Runner. DB, Git, Forge and Model are required.
func New(d Deps) (*Runner, error) {
	if d.DB == nil || d.Git == nil || d.Forge == nil || d.Model == nil {
		return nil, errors.New("run: DB, Git, Forge and Model are required")
	}
	if d.Scan.MaxCallsPerDay < 1 || d.Scan.MaxReposPerDay < 1 || d.Scan.MaxChunksPerRepo < 1 || d.Scan.ChunkTokens < 1 ||
		d.Scan.MaxNanoUSDPerDay < 1 || d.Scan.RescanAfterDays < 1 {
		return nil, fmt.Errorf("run: max calls per day %d, max repos per day %d, max chunks per repo %d, chunk tokens %d, "+
			"max nano USD per day %d and rescan after days %d must be positive", d.Scan.MaxCallsPerDay, d.Scan.MaxReposPerDay,
			d.Scan.MaxChunksPerRepo, d.Scan.ChunkTokens, d.Scan.MaxNanoUSDPerDay, d.Scan.RescanAfterDays)
	}
	r := &Runner{d: d, log: d.Log, now: d.Now, sleep: d.Sleep, count: d.Count, locks: newKeyedLocks(),
		known: map[string]listing{}, judge: scan.Judge}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.sleep == nil {
		r.sleep = kitrun.Sleep
	}
	if r.count == nil {
		counter, err := tokens.New()
		if err != nil {
			return nil, fmt.Errorf("run: %w", err)
		}
		r.count = counter.Count
	}
	return r, nil
}

// Run starts one loop per team with the security scan on and blocks until
// ctx ends. A team's failure, a panic included, ends that team's day only:
// the other teams go on, and so does its own next day.
func (r *Runner) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, team := range r.d.Teams {
		if !team.SecurityScan {
			continue
		}
		wg.Go(func() { r.teamLoop(logging.With(ctx, "team", team.Slug), team) })
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}

// teamLoop runs the team's current scan day unless it is finished, then
// sleeps until the next one starts.
func (r *Runner) teamLoop(ctx context.Context, team *config.Team) {
	for {
		day, next := r.scanDay(r.now())
		// Bound here, not in RunDay: the lines on a day that failed or
		// panicked are logged outside it.
		dayCtx := logging.With(ctx, "run_id", team.Slug+"/"+day)
		if err := r.safeRunDay(dayCtx, team, day); err != nil && ctx.Err() == nil {
			r.log.ErrorContext(dayCtx, "scan_day_failed", "day", day, logging.Err(err))
		}
		if !r.sleep(ctx, next.Sub(r.now())) {
			return
		}
	}
}

// safeRunDay is RunDay with a panic turned into an error, so one team's
// panic cannot take the process down.
func (r *Runner) safeRunDay(ctx context.Context, team *config.Team, day string) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
			r.finishDay(context.WithoutCancel(ctx), team, day, dayFailed)
		}
	}()
	return r.RunDay(ctx, team, day)
}

// Repos are the team's repos as its latest scan day in this process listed
// them (teams.yaml and claims, exclusions applied), in listing order; nil
// before the team's first day since the start. A project whose listing failed
// has the repos of its last one, after the others. In memory only: the store
// has rows for scanned repos alone.
func (r *Runner) Repos(team string) []store.RepoRef {
	r.knownMu.Lock()
	defer r.knownMu.Unlock()
	return slices.Clone(r.known[team].refs)
}

// Unlisted are the keys (upper case) of the team's projects no repo in Repos
// speaks for: their listing failed, and none before it since the start could
// stand in. A repo of theirs is unknown, not given up. A project listed before,
// or gone from the forge, is none.
func (r *Runner) Unlisted(team string) []string {
	r.knownMu.Lock()
	defer r.knownMu.Unlock()
	return slices.Clone(r.known[team].unlisted)
}

// listing is a team's repo list as published: refs all of it, whole the part
// of each project held whole, by key (upper case); unlisted as Unlisted has it.
type listing struct {
	refs     []store.RepoRef
	whole    map[string][]store.RepoRef
	unlisted []string
}

// setKnown publishes what the day listed: refs, and of them whole by project.
// A project of failed keeps its last published listing.
func (r *Runner) setKnown(team string, refs []store.RepoRef, whole map[string][]store.RepoRef, failed map[string]bool) {
	r.knownMu.Lock()
	defer r.knownMu.Unlock()
	l := listing{refs: refs, whole: whole}
	for _, key := range slices.Sorted(maps.Keys(failed)) {
		last, ok := r.known[team].whole[key]
		if !ok {
			l.unlisted = append(l.unlisted, key)
			continue
		}
		l.refs, l.whole[key] = append(l.refs, last...), last
	}
	r.known[team] = l
}

// dayFormat is a scan day's name, as days.day stores it.
const dayFormat = "2006-01-02"

// scanDay is the scan day now falls in, named by the date it started on,
// and when the next one starts. A day starts at DayStartHour:DayStartMinute
// in now's location; time.Date carries a DST change.
func (r *Runner) scanDay(now time.Time) (string, time.Time) {
	h, m := r.d.Scan.DayStartHour, r.d.Scan.DayStartMinute
	start := time.Date(now.Year(), now.Month(), now.Day(), h, m, 0, 0, now.Location())
	if now.Before(start) {
		start = time.Date(now.Year(), now.Month(), now.Day()-1, h, m, 0, 0, now.Location())
	}
	next := time.Date(start.Year(), start.Month(), start.Day()+1, h, m, 0, 0, now.Location())
	return start.Format(dayFormat), next
}
