package run

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/onboarding"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

const dayFailed = store.DayFailed

// RunDay runs the team's scan day: older days still open finished as
// interrupted, the day claimed on first call, the clones of no running scan
// removed, the reports that never went through retried, then the running
// scan resumed and repos tried in rotation until the day's calls are used
// up, its spend reached Scan.MaxNanoUSDPerDay (spent), Scan.MaxReposPerDay
// repos got scan work or a report PR, or no repo is left, then finished with
// the matching outcome. A finished day only has its repos listed (Repos), its
// outcome stands whatever comes of it. ctx ending leaves the day open, for the next start to
// resume; any other error finishes it as failed and is returned.
func (r *Runner) RunDay(ctx context.Context, team *config.Team, day string) error {
	ctx = logging.With(ctx, "team", team.Slug)
	// A day a shutdown left open past the next day's start is never resumed:
	// only the current day is. Its running scan goes on in this one.
	if n, err := store.FinishDaysBefore(ctx, r.d.DB, team.Slug, day, store.DayInterrupted, r.now()); err != nil {
		return err
	} else if n > 0 {
		r.log.WarnContext(ctx, "scan_days_interrupted", "before", day, "days", n)
	}
	d, created, err := store.ClaimDay(ctx, r.d.DB, team.Slug, day, r.now())
	if err != nil {
		return err
	}
	if d.FinishedAt != nil {
		// Finished before a restart: the list is gone with the old process, and
		// the status page would count the repos given up until the next day.
		if err := r.listOnly(ctx, team); err != nil && ctx.Err() == nil {
			r.log.WarnContext(ctx, "repos_unlisted", "day", day, logging.Err(err))
		}
		return nil
	}
	if created {
		r.log.InfoContext(ctx, "scan_day_started", "day", day)
	} else {
		r.log.InfoContext(ctx, "scan_day_resumed", "day", day)
	}
	outcome, err := r.workDay(ctx, team, day)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		outcome = dayFailed
	}
	r.finishDay(ctx, team, day, outcome)
	return err
}

func (r *Runner) finishDay(ctx context.Context, team *config.Team, day, outcome string) {
	if _, err := store.FinishDay(ctx, r.d.DB, team.Slug, day, outcome, r.now()); err != nil {
		r.log.ErrorContext(ctx, "scan_day_finish_failed", "day", day, logging.Err(err))
		return
	}
	r.log.InfoContext(ctx, "scan_day_finished", "day", day, "outcome", outcome)
}

// dayWork is one team's scan day as it runs; nothing of it outlives the
// day.
type dayWork struct {
	r     *Runner
	team  *config.Team
	day   string
	fg    Forge
	asker scan.Asker
	// repos are the team's repos today, exclusions applied; held is their
	// keys.
	repos []candidate
	held  map[repoKey]bool
	// unlisted are the project keys (upper case) whose listing failed today:
	// their repos are unknown, not unheld, so their running scan is not
	// ended as gone.
	unlisted map[string]bool
	// whole are the repos of each project listed today, by key (upper case);
	// one gone from the forge has none.
	whole map[string][]store.RepoRef
	// tried are the repos worked or passed over today: each at most once.
	tried map[repoKey]bool
	// scanned are the repos that got scan work today (work ran on their
	// scan) or a report PR (report), held against Scan.MaxReposPerDay;
	// seeded from the store (store.DayRepos), so a restart within the day
	// counts both. A repo only skipped is not.
	scanned map[repoKey]bool
	// running is the repo of the scan running when the day's retries began,
	// nil for none: it is resumed after them and may open a PR, so the
	// retries count it among the day's repos (retryMayOpen).
	running *repoKey
	// worked is set once a scan made a call or ended today; failed counts
	// the repos passed over on an error.
	worked bool
	failed int
	// unpricedLogged is set once cost_unpriced was logged for the day.
	unpricedLogged bool
}

// repoKey is a repo as compared: project key upper case, slug lower case,
// as the forge compares both.
type repoKey struct{ project, repo string }

func keyOf(project, repo string) repoKey {
	return repoKey{project: strings.ToUpper(project), repo: strings.ToLower(repo)}
}

// candidate is one repo of the team: its reference as configured or
// listed, and the forge's view of it when the project listing gave one.
type candidate struct {
	ref  store.RepoRef
	info *forge.Repo
}

// listOnly publishes the team's repo list and does nothing else.
func (r *Runner) listOnly(ctx context.Context, team *config.Team) error {
	fg, err := r.d.Forge(team)
	if err != nil {
		return fmt.Errorf("forge client: %w", err)
	}
	w := &dayWork{r: r, team: team, fg: fg, unlisted: map[string]bool{}, whole: map[string][]store.RepoRef{}}
	if w.repos, err = w.listRepos(ctx); err != nil {
		return err
	}
	w.publish()
	return nil
}

// publish hands the day's repo list to the status page.
func (w *dayWork) publish() {
	refs := make([]store.RepoRef, 0, len(w.repos))
	for _, c := range w.repos {
		refs = append(refs, c.ref)
	}
	w.r.setKnown(w.team.Slug, refs, w.whole, w.unlisted)
}

func (r *Runner) workDay(ctx context.Context, team *config.Team, day string) (string, error) {
	if err := r.sweepClones(ctx, team.Slug); err != nil {
		return "", err
	}
	fg, err := r.d.Forge(team)
	if err != nil {
		return "", fmt.Errorf("forge client: %w", err)
	}
	asker, err := r.d.Model(team)
	if err != nil {
		return "", fmt.Errorf("model client: %w", err)
	}
	w := &dayWork{r: r, team: team, day: day, fg: fg, asker: asker, held: map[repoKey]bool{}, tried: map[repoKey]bool{},
		scanned: map[repoKey]bool{}, unlisted: map[string]bool{}, whole: map[string][]store.RepoRef{}}
	if w.repos, err = w.listRepos(ctx); err != nil {
		return "", err
	}
	done, err := store.DayRepos(ctx, r.d.DB, team.Slug, day)
	if err != nil {
		return "", err
	}
	for _, ref := range done {
		w.scanned[keyOf(ref.Project, ref.Repo)] = true
	}
	for _, c := range w.repos {
		w.held[keyOf(c.ref.Project, c.ref.Repo)] = true
	}
	w.publish()
	if running, err := store.RunningScan(ctx, r.d.DB, team.Slug); err != nil {
		return "", err
	} else if running != nil {
		k := keyOf(running.Project, running.Repo)
		w.running = &k
	}
	if err := w.retryReports(ctx); err != nil {
		return "", err
	}
	for {
		if limit, err := w.spent(ctx); err != nil || limit != "" {
			return limit, err
		}
		running, err := store.RunningScan(ctx, r.d.DB, team.Slug)
		if err != nil {
			return "", err
		}
		if running != nil {
			if err := w.resumeChecked(ctx, running); err != nil {
				return endOf(err)
			}
			continue
		}
		c, ok, err := w.pick(ctx)
		if err != nil {
			return "", err
		}
		if !ok {
			if w.failed > 0 && !w.worked {
				r.log.WarnContext(ctx, "scan_day_all_failed", "day", day, "failed", w.failed)
				return dayFailed, nil
			}
			return store.DayNothingToScan, nil
		}
		// The running scan always goes on; a new one only while the day has
		// a repo left: each scanned repo can open a report PR.
		if len(w.scanned) >= r.d.Scan.MaxReposPerDay {
			return store.DayRepoLimit, nil
		}
		w.tried[keyOf(c.ref.Project, c.ref.Repo)] = true
		if err := w.start(ctx, c); err != nil {
			return endOf(err)
		}
	}
}

// spent is the limit that holds back the day's next profile or scan call, and
// by its spend alone the next fix call (overDayCost):
// store.DayBudgetSpent once the day's calls are used up, else
// store.DayCostLimit once the day's spend (store.DaySpent: every call, the
// judge's too) reached Scan.MaxNanoUSDPerDay; "" when neither holds. The call
// budget is asked first, so a day stopped by both is budget_spent; both come
// before the repo limit, which only holds back a new repo. The cap is checked
// before a call, not after: the call that crosses it is made, and so is the
// judging of what the day found (judgeAll is never held back), so a day can
// end over the cap by that call and the judge runs that follow it. An
// answered call without a cost adds nothing to the spend, so the day is
// measured short, never stopped by what is missing: logged once per day run
// (cost_unpriced) as soon as one is among the day's calls.
func (w *dayWork) spent(ctx context.Context) (string, error) {
	db, s := w.r.d.DB, w.r.d.Scan
	left, err := store.RemainingBudget(ctx, db, w.team.Slug, w.day, s.MaxCallsPerDay)
	if err != nil {
		return "", err
	}
	if left == 0 {
		return store.DayBudgetSpent, nil
	}
	spend, err := store.DaySpent(ctx, db, w.team.Slug, w.day)
	if err != nil {
		return "", err
	}
	if spend.Unpriced > 0 && !w.unpricedLogged {
		w.unpricedLogged = true
		w.r.log.WarnContext(ctx, "cost_unpriced", "day", w.day, "calls", spend.Calls, "priced", spend.Priced,
			"unpriced", spend.Unpriced)
	}
	if spend.NanoUSD >= s.MaxNanoUSDPerDay {
		return store.DayCostLimit, nil
	}
	return "", nil
}

// sweepClones removes the team's clones that belong to no running scan,
// each under its lock, so a fetch in flight is never swept. Only the running
// scan's clone may stay between days: a scan whose rows were purged (its
// claim removed) while the runner was not working on it leaves its clone
// behind, the source of a repo the team gave up. A failed removal is logged.
func (r *Runner) sweepClones(ctx context.Context, team string) error {
	running, err := store.RunningScan(ctx, r.d.DB, team)
	if err != nil {
		return err
	}
	clones, err := r.d.Git.Clones(team)
	if err != nil {
		r.log.WarnContext(ctx, "clone_sweep_failed", logging.Err(err))
		return nil
	}
	for _, c := range clones {
		if running != nil && c == (gitrepo.Repo{Team: team, Project: running.Project, Slug: running.Repo}) {
			continue
		}
		unlock := r.locks.lock(c.String())
		err := r.d.Git.Remove(c)
		unlock()
		if err != nil {
			r.log.WarnContext(ctx, "clone_remove_failed", "project", c.Project, "repo", c.Slug, logging.Err(err))
			continue
		}
		r.log.InfoContext(ctx, "clone_swept", "project", c.Project, "repo", c.Slug)
	}
	return nil
}

// endOf is the day's outcome for an error from a scan's work: a failed
// model call (errModelFailed) ends the day as store.DayModelFailed, a
// forge failure on the running scan (errForgeFailed) as
// store.DayForgeFailed; any other error is returned and fails it.
func endOf(err error) (string, error) {
	switch {
	case errors.Is(err, errModelFailed):
		return store.DayModelFailed, nil
	case errors.Is(err, errForgeFailed):
		return store.DayForgeFailed, nil
	}
	return "", err
}

// resumeChecked resumes the running scan and refuses a resume that changed
// nothing: no call, no cursor move, no failure counted, the scan still
// running. The day loop would spin on it. The refusal counts as a failure at
// the cursor (gitFailure), so a scan stuck that way cannot hold the team's
// slot for good.
func (w *dayWork) resumeChecked(ctx context.Context, s *store.Scan) error {
	db := w.r.d.DB
	w.tried[keyOf(s.Project, s.Repo)] = true
	used, err := store.BudgetCallsUsed(ctx, db, w.team.Slug, w.day)
	if err != nil {
		return err
	}
	repo := gitrepo.Repo{Team: w.team.Slug, Project: s.Project, Slug: s.Repo}
	if err := w.vanished(ctx, s.ID, repo, w.resume(ctx, s)); err != nil {
		return err
	}
	after, err := store.RunningScan(ctx, db, w.team.Slug)
	if err != nil || after == nil || after.ID != s.ID {
		return err
	}
	usedAfter, err := store.BudgetCallsUsed(ctx, db, w.team.Slug, w.day)
	if err != nil {
		return err
	}
	if usedAfter == used && after.NextIndex == s.NextIndex && after.NextLine == s.NextLine &&
		after.FailedAttempts == s.FailedAttempts && (after.RepoProfile == nil) == (s.RepoProfile == nil) {
		return w.gitFailure(ctx, s, repo, "no_progress", fmt.Errorf("scan %d made no progress", s.ID))
	}
	return nil
}

// claims are the team's on its current server: one proved on another says
// nothing about a project of the same key here.
func (w *dayWork) claims(ctx context.Context) ([]config.ProjectScope, error) {
	return store.NewClaims(w.r.d.DB).ClaimsOn(ctx, w.team.Slug, w.team.Forge.BaseURL)
}

// listRepos is the team's repos today: its teams.yaml projects united with
// its claims (onboarding.Union, as onboarding.Effective unites them), a
// whole project listed on the forge without archived repos and without
// those Team.Excluded matches. A repo named explicitly, in teams.yaml repos
// or in a repo claim, is never excluded, even when its project is held whole
// too: Union folds the name into the whole project, so the names are taken
// from both lists before. A project whose listing fails (other than 404) is
// logged and left out for the day (unlisted); only when every project of the
// team failed so is the day failed.
func (w *dayWork) listRepos(ctx context.Context) ([]candidate, error) {
	claims, err := w.claims(ctx)
	if err != nil {
		return nil, err
	}
	explicit := map[repoKey]bool{}
	for _, list := range [][]config.ProjectScope{w.team.Projects, claims} {
		for _, s := range list {
			for _, repo := range s.Repos {
				explicit[keyOf(s.Key, repo)] = true
			}
		}
	}
	var out []candidate
	seen := map[repoKey]bool{}
	add := func(c candidate) {
		if k := keyOf(c.ref.Project, c.ref.Repo); !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	scopes := onboarding.Union(w.team.Projects, claims)
	var errs []error
	for _, s := range scopes {
		if s.Repos != nil {
			for _, repo := range s.Repos {
				c, ok := w.resolve(ctx, s.Key, repo)
				if ok {
					add(c)
				}
			}
			continue
		}
		key := strings.ToUpper(s.Key)
		listed, err := w.fg.ListProjectRepos(ctx, s.Key)
		if err != nil {
			if forge.Status(err) == http.StatusNotFound {
				w.whole[key] = nil
				w.r.log.WarnContext(ctx, "project_gone", "project", s.Key)
				continue
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			w.unlisted[key] = true
			errs = append(errs, fmt.Errorf("list project %s: %w", s.Key, err))
			w.r.log.WarnContext(ctx, "project_unlisted", "project", s.Key, logging.Err(err))
			continue
		}
		w.whole[key] = nil
		for _, br := range listed {
			project := cmp.Or(br.Project, s.Key)
			if br.Archived {
				continue
			}
			if !explicit[keyOf(project, br.Slug)] && w.team.Excluded(br.Slug) {
				w.r.log.DebugContext(ctx, "repo_excluded", "project", project, "repo", br.Slug)
				continue
			}
			info := br
			ref := store.RepoRef{Project: project, Repo: br.Slug}
			w.whole[key] = append(w.whole[key], ref)
			add(candidate{ref: ref, info: &info})
		}
	}
	if len(errs) > 0 && len(errs) == len(scopes) {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// stillHeld reports whether the team holds the repo right now, by its
// teams.yaml projects and its current claims: the day's listing is made
// once, and a claim removed since (POST /onboard remove) must not be
// scanned. As in listRepos, a repo named explicitly is held; one of a whole
// project only when no exclusion matches it. The two lists are read apart,
// not united (onboarding.Effective): the union folds an explicit name into
// its whole project and loses it.
func (w *dayWork) stillHeld(ctx context.Context, project, repo string) (bool, error) {
	claims, err := w.claims(ctx)
	if err != nil {
		return false, err
	}
	k, whole := keyOf(project, repo), false
	for _, list := range [][]config.ProjectScope{w.team.Projects, claims} {
		for _, s := range list {
			if !strings.EqualFold(s.Key, project) {
				continue
			}
			whole = whole || s.Repos == nil
			for _, r := range s.Repos {
				if keyOf(s.Key, r) == k {
					return true, nil
				}
			}
		}
	}
	return whole && !w.team.Excluded(repo), nil
}

// vanished is err, or nil when the scan's row is gone meanwhile (its claim
// was removed and its rows purged): the scan ended, its clone is removed and
// the day goes on.
func (w *dayWork) vanished(ctx context.Context, scanID int64, repo gitrepo.Repo, err error) error {
	if err == nil || ctx.Err() != nil || errors.Is(err, errModelFailed) || errors.Is(err, errForgeFailed) {
		return err
	}
	if s, gerr := store.GetScan(ctx, w.r.d.DB, scanID); gerr != nil || s != nil {
		return err
	}
	w.worked = true
	w.r.log.WarnContext(ctx, "scan_vanished", "project", repo.Project, "repo", repo.Slug, "scan", scanID, logging.Err(err))
	w.removeClone(ctx, repo)
	return nil
}

// resolve is an explicitly named repo in the forge's spelling, which the
// rotation compares with the stored scans; false when the forge says it is
// gone. On any other error the configured spelling stands and start tries
// again.
func (w *dayWork) resolve(ctx context.Context, project, repo string) (candidate, bool) {
	info, err := w.fg.RepoInfo(ctx, project, repo)
	switch {
	case forge.Status(err) == http.StatusNotFound:
		w.skip(ctx, project, repo, "repo_gone")
		return candidate{}, false
	case err != nil:
		return candidate{ref: store.RepoRef{Project: project, Repo: repo}}, true
	}
	ref := store.RepoRef{Project: cmp.Or(info.Project, project), Repo: cmp.Or(info.Slug, repo)}
	return candidate{ref: ref, info: &info}, true
}

// pick is the first repo in rotation order not tried today.
func (w *dayWork) pick(ctx context.Context) (candidate, bool, error) {
	var refs []store.RepoRef
	byKey := map[repoKey]candidate{}
	for _, c := range w.repos {
		k := keyOf(c.ref.Project, c.ref.Repo)
		if !w.tried[k] {
			refs = append(refs, c.ref)
			byKey[k] = c
		}
	}
	if len(refs) == 0 {
		return candidate{}, false, nil
	}
	order, err := store.RotationOrder(ctx, w.r.d.DB, w.team.Slug, refs)
	if err != nil {
		return candidate{}, false, err
	}
	return byKey[keyOf(order[0].Project, order[0].Repo)], true, nil
}

// skip logs a repo passed over without a scan.
func (w *dayWork) skip(ctx context.Context, project, repo, why string) {
	w.r.log.InfoContext(ctx, "repo_skipped", "project", project, "repo", repo, "reason", why)
}

// passOver logs a repo passed over on an error that is the repo's, not the
// day's: the next repo is tried.
func (w *dayWork) passOver(ctx context.Context, project, repo, what string, err error) {
	w.failed++
	w.r.log.WarnContext(ctx, "repo_failed", "project", project, "repo", repo, "step", what, logging.Err(err))
}

// start tries a repo for a new scan: skipped when its last scan left nothing
// to read at its default branch's head (nothingNew) or found it too large
// there, or while it has a live report PR (a declined one reopened on the
// forge included); else fetched, ordered, its open findings checked against
// the new commit (fixedAt) and what is to read of it (newList) scanned. That
// may be no file: the scan then completes at once, so that the next day skips
// the repo without a clone. A repo of client code alone may have to wait for
// its first scan (deferred).
func (w *dayWork) start(ctx context.Context, c candidate) error {
	r := w.r
	db := r.d.DB
	if held, err := w.stillHeld(ctx, c.ref.Project, c.ref.Repo); err != nil {
		return err
	} else if !held {
		w.skip(ctx, c.ref.Project, c.ref.Repo, "not_held")
		return nil
	}
	info := c.info
	if info == nil {
		got, err := w.fg.RepoInfo(ctx, c.ref.Project, c.ref.Repo)
		if forge.Status(err) == http.StatusNotFound {
			w.skip(ctx, c.ref.Project, c.ref.Repo, "repo_gone")
			return nil
		}
		if err != nil {
			w.passOver(ctx, c.ref.Project, c.ref.Repo, "repo_info", err)
			return nil
		}
		info = &got
	}
	// The forge's spelling from here on: every store row and the clone path.
	project, slug := cmp.Or(info.Project, c.ref.Project), cmp.Or(info.Slug, c.ref.Repo)
	switch {
	case info.Archived:
		w.skip(ctx, project, slug, "archived")
		return nil
	case info.CloneURL == "":
		w.passOver(ctx, project, slug, "clone_url", forge.ErrNoHTTPClone)
		return nil
	}
	branch, head, ok := w.defaultHead(ctx, project, slug)
	if !ok {
		return nil
	}
	if last, err := store.LastScan(ctx, db, w.team.Slug, project, slug); err != nil {
		return err
	} else if last != nil {
		if last.Status == store.ScanTooLarge && last.CommitID == head {
			w.skip(ctx, project, slug, "too_large_unchanged")
			return nil
		}
		if done, err := r.nothingNew(ctx, last, head); err != nil {
			return err
		} else if done {
			w.skip(ctx, project, slug, "unchanged")
			return nil
		}
	}
	if live, err := w.livePR(ctx, project, slug); err != nil {
		return err
	} else if live {
		w.skip(ctx, project, slug, "live_pr")
		return nil
	}

	repo := gitrepo.Repo{Team: w.team.Slug, Project: project, Slug: slug}
	commit, st, err := w.fetch(ctx, repo, info.CloneURL, branch)
	switch {
	case errors.Is(err, gitrepo.ErrTooLarge):
		id, serr := w.tooLarge(ctx, store.NewScan{TeamSlug: w.team.Slug, Project: project, Repo: slug, Branch: branch, CommitID: head})
		w.recordFetch(ctx, repo, id, st, err)
		return serr
	case errors.Is(err, gitrepo.ErrBranchNotFound):
		w.skip(ctx, project, slug, "branch_gone")
		return nil
	case err != nil:
		w.recordFetch(ctx, repo, nil, st, err)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		w.passOver(ctx, project, slug, "fetch", err)
		return nil
	}
	sr, fixed, err := w.openNew(ctx, repo, commit)
	if err != nil {
		w.recordFetch(ctx, repo, nil, st, nil)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		w.passOver(ctx, project, slug, "open", err)
		w.removeClone(ctx, repo)
		return nil
	}
	if later, err := w.deferred(ctx, sr); err != nil || later {
		w.recordFetch(ctx, repo, nil, st, nil)
		sr.close()
		if err == nil {
			w.removeClone(ctx, repo)
		}
		return err
	}
	id, err := store.InsertScan(ctx, db, sr.newScan(branch, commit, fixed), r.now())
	if err != nil {
		w.recordFetch(ctx, repo, nil, st, nil)
		sr.close()
		return err
	}
	w.recordFetch(ctx, repo, &id, st, nil)
	ctx = forge.WithScan(ctx, id)
	if sr.scan, err = store.GetScan(ctx, db, id); err != nil || sr.scan == nil {
		sr.close()
		return cmp.Or(err, fmt.Errorf("scan %d vanished", id))
	}
	r.log.InfoContext(ctx, "scan_started", "project", project, "repo", slug, "scan", id, "commit", shortSHA(commit),
		"files", len(sr.list), "unchanged", sr.scan.FilesUnchanged,
		"client_unread", sr.scan.FilesClientUnread)
	w.logResolved(ctx, sr.scan, fixed, store.ResolvedGone)
	return w.work(ctx, sr)
}

// deferred puts a repo of client code alone (files.Plan.ClientOnly) behind the
// team's other repos still to get their first scan, and reports whether it did:
// a flaw in a backend does more harm, and a day scans few repos. Only a clone
// tells what a repo holds, so the repo is marked (store.MarkClientOnly) and
// waits in the rotation from then on. A marked one is never deferred again: it
// comes up once no other is left, today still if so.
func (w *dayWork) deferred(ctx context.Context, sr *scanRun) (bool, error) {
	if !sr.plan.ClientOnly() {
		return false, nil
	}
	self := keyOf(sr.repo.Project, sr.repo.Slug)
	refs := []store.RepoRef{{Project: sr.repo.Project, Repo: sr.repo.Slug}}
	for _, c := range w.repos {
		if k := keyOf(c.ref.Project, c.ref.Repo); k != self && !w.tried[k] {
			refs = append(refs, c.ref)
		}
	}
	due, err := store.FirstScansDue(ctx, w.r.d.DB, w.team.Slug, refs)
	if err != nil {
		return false, err
	}
	if len(due) < 2 || due[0] != refs[0] {
		return false, nil
	}
	if err := store.MarkClientOnly(ctx, w.r.d.DB, w.team.Slug, sr.repo.Project, sr.repo.Slug, w.r.now()); err != nil {
		return false, err
	}
	delete(w.tried, self)
	w.r.log.InfoContext(ctx, "repo_deferred", "project", sr.repo.Project, "repo", sr.repo.Slug, "reason", "client_only",
		"first_scans_due", len(due)-1)
	return true, nil
}

// livePR reports whether the repo has a live report PR, a declined one
// reopened on the forge included.
func (w *dayWork) livePR(ctx context.Context, project, slug string) (bool, error) {
	pr, err := store.LivePR(ctx, w.r.d.DB, w.team.Slug, project, slug)
	if err != nil {
		return false, err
	}
	if pr != nil {
		return w.settlePR(ctx, project, slug)
	}
	return w.reopened(ctx, project, slug)
}

// settlePR asks the Reporter whether the repo's live report PR is still
// live on the forge: only the webhook and a report close the row otherwise,
// and a missed close event would skip the repo for good. A forge error
// keeps it live for today (logged); only a shutdown is returned.
func (w *dayWork) settlePR(ctx context.Context, project, slug string) (bool, error) {
	settler, ok := w.r.d.Reporter.(Settler)
	if !ok {
		return true, nil
	}
	live, err := settler.Settle(ctx, w.team, project, slug)
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	if err != nil {
		w.r.log.WarnContext(ctx, "report_pr_unsettled", "project", project, "repo", slug, logging.Err(err))
		return true, nil
	}
	return live, nil
}

// reopened asks the Reporter whether the repo's latest report PR, recorded
// declined, was reopened on the forge (Reopener), which records it open
// again. A forge error is logged and the repo stays a candidate; only a
// shutdown is returned.
func (w *dayWork) reopened(ctx context.Context, project, slug string) (bool, error) {
	ro, ok := w.r.d.Reporter.(Reopener)
	if !ok {
		return false, nil
	}
	reopened, err := ro.Reopened(ctx, w.team, project, slug)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		w.r.log.WarnContext(ctx, "report_pr_reopen_unchecked", "project", project, "repo", slug, logging.Err(err))
		return false, nil
	}
	return reopened, nil
}

// defaultHead is the repo's default branch, as a bare name, and its head;
// false (logged) when the repo or the branch is not there or the forge
// failed.
func (w *dayWork) defaultHead(ctx context.Context, project, slug string) (branch, head string, ok bool) {
	ref, err := w.fg.DefaultBranch(ctx, project, slug)
	if forge.Status(err) == http.StatusNotFound {
		w.skip(ctx, project, slug, "repo_gone")
		return "", "", false
	}
	if err != nil {
		w.passOver(ctx, project, slug, "default_branch", err)
		return "", "", false
	}
	branch = strings.TrimPrefix(ref, "refs/heads/")
	head, found, err := w.fg.BranchHead(ctx, project, slug, branch)
	if err != nil {
		w.passOver(ctx, project, slug, "branch_head", err)
		return "", "", false
	}
	if !found {
		w.skip(ctx, project, slug, "no_default_branch")
		return "", "", false
	}
	return branch, head, true
}

// tooLarge records a repo over the clone size limit: its directory is gone
// already. Returns the row's id, nil when none was written.
func (w *dayWork) tooLarge(ctx context.Context, s store.NewScan) (*int64, error) {
	id, err := store.InsertTooLargeScan(ctx, w.r.d.DB, s, w.r.now())
	if err != nil {
		return nil, err
	}
	w.worked = true
	w.r.log.WarnContext(ctx, "repo_too_large", "project", s.Project, "repo", s.Repo, "scan", id)
	return &id, nil
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}
