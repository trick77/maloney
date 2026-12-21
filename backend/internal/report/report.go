// Package report posts a scan's critical findings into the repo's report
// PR: one PR per repo while it is live, one comment per finding, each in the
// team's language and each muted by a fixed reply phrase.
package report

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// BranchPrefix starts every report branch; the report day completes it.
// Review bots are configured to ignore pull requests from branches with
// this prefix, so it must not change.
const BranchPrefix = "maloney/security-scan-"

// maxBranchTries bounds the numeric suffixes tried when the day's branch
// exists already (an earlier report the same day, a crashed attempt).
const maxBranchTries = 9

// Bitbucket is the part of the team's Bitbucket client a report needs;
// *bitbucket.Client implements it.
type Bitbucket interface {
	RepoInfo(ctx context.Context, project, repo string) (bitbucket.Repo, error)
	DefaultBranch(ctx context.Context, project, repo string) (string, error)
	BranchHead(ctx context.Context, project, repo, branch string) (commit string, found bool, err error)
	CreateBranch(ctx context.Context, project, repo, name, startPoint string) error
	DeleteBranch(ctx context.Context, project, repo, name string) error
	EditFile(ctx context.Context, project, repo, branch, path, sourceCommitID, message string, content []byte) (string, error)
	DefaultReviewers(ctx context.Context, project, repo string, repoID int, fromBranch, toBranch string) ([]string, error)
	CreatePR(ctx context.Context, project, repo string, pr bitbucket.NewPR) (int, error)
	PRState(ctx context.Context, project, repo string, prID int) (string, error)
	PRByBranch(ctx context.Context, project, repo, branch string) (prID int, state string, found bool, err error)
	PostPRComment(ctx context.Context, project, repo string, prID int, text string) (id, version int, err error)
	BrowseURL(project, repo, path, at string, line int) string
	BotUsername() string
}

var _ Bitbucket = (*bitbucket.Client)(nil)

// Clock is the time the report day and the store's timestamps come from.
type Clock interface {
	Now() time.Time
}

// SystemClock is the wall clock.
type SystemClock struct{}

// Now is time.Now.
func (SystemClock) Now() time.Time { return time.Now() }

// Deps is what a report runs on. Bitbucket hands out the team's client
// (ClientFor in production); Log nil discards; MaxCommentsPerPR below 1 is
// config.DefaultScanMaxComments.
type Deps struct {
	DB        *sql.DB
	Bitbucket func(team *config.Team) (Bitbucket, error)
	Clock     Clock
	Log       *slog.Logger
	// MaxCommentsPerPR is the finding comments one report PR holds
	// (config.Scan.MaxCommentsPerPR).
	MaxCommentsPerPR int
}

// Result is what one Report call did.
type Result struct {
	// Opened: the call opened a new report PR.
	Opened bool
	// Posted are the comments posted, Linked the findings linked to a
	// comment the PR holds, Failed the comments that could not be posted.
	Posted, Linked, Failed int
	// Left are the findings left unreported because the PR holds
	// MaxCommentsPerPR comments, or because the call's Gate let it open no
	// PR: they wait for a later call.
	Left int
}

// Gate is asked right before a Report call opens a new PR, after the repo's
// live PR was settled and a reopened one looked for; false opens none and
// leaves the findings (Result.Left). A call that posts into a live PR, or
// has nothing to post, never asks. nil always opens.
type Gate func(ctx context.Context) bool

// ClientFor is Deps.Bitbucket for production: the team's own client, logging
// through log with team=. One client per team, kept while the team's
// Bitbucket settings stay the same (its transport pools connections).
func ClientFor(log *slog.Logger) func(team *config.Team) (Bitbucket, error) {
	type entry struct {
		cfg    config.Bitbucket
		client *bitbucket.Client
	}
	var mu sync.Mutex
	clients := map[string]entry{}
	return func(team *config.Team) (Bitbucket, error) {
		mu.Lock()
		defer mu.Unlock()
		if e, ok := clients[team.Slug]; ok && e.cfg == team.Bitbucket {
			return e.client, nil
		}
		c, err := bitbucket.New(team.Slug, team.Bitbucket, log)
		if err != nil {
			return nil, err
		}
		clients[team.Slug] = entry{team.Bitbucket, c}
		return c, nil
	}
}

// Reporter is Gated bound to its deps, for a caller that wants an
// interface Report(ctx, team, scanID, mayOpen) (Result, error).
type Reporter struct{ deps Deps }

// New binds Gated to deps.
func New(deps Deps) *Reporter { return &Reporter{deps: deps} }

// Report is the package Gated on r's deps.
func (r *Reporter) Report(ctx context.Context, team *config.Team, scanID int64, mayOpen Gate) (Result, error) {
	return Gated(ctx, r.deps, team, scanID, mayOpen)
}

// Settle is the package Settle on r's deps.
func (r *Reporter) Settle(ctx context.Context, team *config.Team, project, repo string) (bool, error) {
	return Settle(ctx, r.deps, team, project, repo)
}

// Settle checks the repo's live report PR against Bitbucket, as Report does
// before it posts, and closes the row when the PR was declined, merged or is
// gone (the webhook may have missed it). live reports whether the repo still
// has a live PR; false when it had none. On an error the row is left as it
// is.
func Settle(ctx context.Context, d Deps, team *config.Team, project, repo string) (live bool, err error) {
	p, err := store.LivePR(ctx, d.DB, team.Slug, project, repo)
	if err != nil || p == nil {
		return false, err
	}
	bb, err := d.Bitbucket(team)
	if err != nil {
		return true, fmt.Errorf("settle PR of %s/%s: %w", project, repo, err)
	}
	log := d.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	clock := d.Clock
	if clock == nil {
		clock = SystemClock{}
	}
	r := &run{db: d.DB, bb: bb, clock: clock, team: team,
		log: log.With("team", team.Slug, "project", project, "repo", repo)}
	if p, err = r.settle(ctx, p); err != nil {
		return true, err
	}
	return p != nil, nil
}

// Report posts the scan's unreported critical findings (store.
// UnreportedCritical) into the repo's report PR, opening one when the repo
// has none live and its latest PR, declined, was not reopened in Bitbucket
// (Reopened); a reopened one is recorded open and posted into. A reopen
// check that fails is logged and counts as not reopened. Nothing to
// post opens nothing. A PR holds at most
// Deps.MaxCommentsPerPR comments, counted over every call that posted into
// it; the findings over the cap stay unreported (Result.Left) and go into
// the next PR, opened by a later call once this one is merged or declined
// (the caller's Gate decides whether the repo moved on meanwhile).
// Safe to call again at any point, a crash included: each finding is marked
// reported right after its comment, and the PR row is written before
// Bitbucket is asked to open it. A comment that fails is logged and left for
// the next call; the error is for when nothing could be posted at all. A call
// that opened a PR and posted nothing into it returns the error with
// Result.Opened set: the PR stays live, and the next call posts into it
// rather than opening another.
func Report(ctx context.Context, d Deps, team *config.Team, scanID int64) (Result, error) {
	return Gated(ctx, d, team, scanID, nil)
}

// Gated is Report that asks mayOpen before it opens a new PR (Gate).
func Gated(ctx context.Context, d Deps, team *config.Team, scanID int64, mayOpen Gate) (Result, error) {
	log := d.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	log = log.With("team", team.Slug)
	clock := d.Clock
	if clock == nil {
		clock = SystemClock{}
	}
	maxComments := d.MaxCommentsPerPR
	if maxComments < 1 {
		maxComments = config.DefaultScanMaxComments
	}
	sc, err := store.GetScan(ctx, d.DB, scanID)
	if err != nil {
		return Result{}, err
	}
	if sc == nil {
		return Result{}, fmt.Errorf("report scan %d: %w", scanID, store.ErrNotFound)
	}
	if sc.TeamSlug != team.Slug {
		return Result{}, fmt.Errorf("report scan %d: scan of team %s, not %s", scanID, sc.TeamSlug, team.Slug)
	}
	bb, err := d.Bitbucket(team)
	if err != nil {
		return Result{}, fmt.Errorf("report scan %d: %w", scanID, err)
	}
	r := &run{db: d.DB, bb: bb, clock: clock, team: team, scan: sc, max: maxComments, mayOpen: mayOpen,
		log: log.With("project", sc.Project, "repo", sc.Repo, "scan", scanID)}
	err = r.report(ctx)
	return r.res, err
}

// run is one Report call.
type run struct {
	db    *sql.DB
	bb    Bitbucket
	clock Clock
	team  *config.Team
	scan  *store.Scan
	log   *slog.Logger
	// max is the comments a PR holds; res is what the call did so far.
	max int
	res Result
	// mayOpen is the call's Gate; nil opens.
	mayOpen Gate
}

func (r *run) report(ctx context.Context) error {
	live, err := store.LivePR(ctx, r.db, r.team.Slug, r.scan.Project, r.scan.Repo)
	if err != nil {
		return err
	}
	hadLive := live != nil
	if hadLive {
		// Settled before the findings are read: a PR that closed meanwhile
		// gives its findings back to UnreportedCritical.
		if live, err = r.settle(ctx, live); err != nil {
			return err
		}
	}
	fs, err := store.UnreportedCritical(ctx, r.db, r.scan.ID)
	if err != nil {
		return err
	}
	fs = neverPostedFirst(fs)
	if len(fs) == 0 {
		return nil
	}
	if !hadLive {
		// Bitbucket sends no event for a reopen: a declined PR open again is
		// posted into, within the cap, not joined by a second one. Findings
		// it holds are skipped by post. A row settle just closed was asked
		// already. A check that fails is no reason to report nothing: logged,
		// and the PR counts as not reopened, as the runner's own check does.
		latest, err := store.LatestPR(ctx, r.db, r.team.Slug, r.scan.Project, r.scan.Repo)
		if err != nil {
			return err
		}
		if live, err = r.reopen(ctx, latest); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.log.WarnContext(ctx, "report_pr_reopen_unchecked", logging.Err(err))
			live = nil
		}
	}
	var held []store.Finding
	if live != nil {
		if held, err = store.PRFindings(ctx, r.db, live.ID); err != nil {
			return err
		}
	} else {
		if r.mayOpen != nil && !r.mayOpen(ctx) {
			r.res.Left = len(fs)
			return nil
		}
		if live, err = r.open(ctx, fs); err != nil {
			return err
		}
		r.res.Opened = true
	}
	return r.post(ctx, live, held, fs)
}

// neverPostedFirst is fs without the findings posted before (in a PR that
// closed since) when it holds any finding never posted: under the comment
// cap the ones posted before would take the next PR's slots again and
// again, and the rest would never get a turn. The team saw them in the PR
// it closed; a later scan reports them again as repeats. When every finding
// was posted before, fs is reported as it is.
func neverPostedFirst(fs []store.Finding) []store.Finding {
	var fresh []store.Finding
	for _, f := range fs {
		if f.ReportedAt == nil {
			fresh = append(fresh, f)
		}
	}
	if len(fresh) == 0 {
		return fs
	}
	return fresh
}

// commentCount is the distinct comments among a PR's findings: linked
// findings share their comment.
func commentCount(held []store.Finding) int {
	seen := map[int64]bool{}
	for _, h := range held {
		if h.CommentID != nil {
			seen[*h.CommentID] = true
		}
	}
	return len(seen)
}

// fits is how many of fs a new PR with room for slots comments takes,
// posted or linked (a finding overlapping one posted before it), as post
// takes them when every comment goes through.
func fits(fs []store.Finding, slots int) int {
	var held []store.Finding
	taken, posts := 0, 0
	for i, f := range fs {
		if _, ok := heldComment(held, f); ok {
			taken++
			continue
		}
		if posts >= slots {
			continue
		}
		id := int64(-1 - i)
		f.CommentID = &id
		held = append(held, f)
		posts++
		taken++
	}
	return taken
}

// settle checks the live row against Bitbucket and returns it when the
// running scan can post into it, nil when it is closed now.
//   - open: the PR is asked for its state; a PR declined, merged or gone
//     closes the row (the webhook may have missed it).
//   - opening (a crash between the row and SetPROpened): the PR on the
//     row's branch is adopted when Bitbucket has it open; otherwise the row
//     is closed (as declined/merged when the PR on the branch is, else
//     deleted) and a new PR is opened from scratch.
func (r *run) settle(ctx context.Context, p *store.PR) (*store.PR, error) {
	project, repo := p.Project, p.Repo
	now := r.clock.Now()
	if p.State == store.PROpen && p.PRID != nil {
		state, err := r.bb.PRState(ctx, project, repo, *p.PRID)
		closeAs := ""
		switch {
		case bitbucket.Status(err) == http.StatusNotFound:
			closeAs = store.PRDeleted
		case err != nil:
			return nil, fmt.Errorf("read state of PR #%d: %w", *p.PRID, err)
		default:
			closeAs = closedState(state)
		}
		if closeAs == "" {
			return p, nil
		}
		if err := store.SetPRState(ctx, r.db, p.ID, closeAs, now); err != nil {
			return nil, err
		}
		r.log.InfoContext(ctx, "report_pr_closed", "pr", *p.PRID, "state", closeAs)
		return nil, nil
	}

	prID, state, found, err := r.bb.PRByBranch(ctx, project, repo, p.Branch)
	if err != nil {
		return nil, fmt.Errorf("find PR of branch %s: %w", p.Branch, err)
	}
	if !found {
		if err := store.SetPRState(ctx, r.db, p.ID, store.PRDeleted, now); err != nil {
			return nil, err
		}
		r.log.InfoContext(ctx, "report_pr_cleared", "branch", p.Branch)
		// The crashed attempt's branch carries no PR: removed, so failed
		// attempts do not pile up suffixed branches. Best effort; 404 is a
		// branch never created.
		if err := r.bb.DeleteBranch(ctx, project, repo, p.Branch); err != nil && bitbucket.Status(err) != http.StatusNotFound {
			r.log.WarnContext(ctx, "report_branch_left", "branch", p.Branch, logging.Err(err))
		}
		return nil, nil
	}
	if err := store.SetPROpened(ctx, r.db, p.ID, prID); err != nil {
		return nil, err
	}
	if closeAs := closedState(state); closeAs != "" {
		if err := store.SetPRState(ctx, r.db, p.ID, closeAs, now); err != nil {
			return nil, err
		}
		r.log.InfoContext(ctx, "report_pr_closed", "pr", prID, "state", closeAs)
		return nil, nil
	}
	r.log.InfoContext(ctx, "report_pr_adopted", "pr", prID, "branch", p.Branch)
	p.PRID, p.State = &prID, store.PROpen
	return p, nil
}

// closedState is the row state for a Bitbucket PR state, "" for OPEN (and
// anything unknown: left as it is).
func closedState(state string) string {
	switch state {
	case "DECLINED":
		return store.PRDeclined
	case "MERGED":
		return store.PRMerged
	}
	return ""
}

// open opens the report PR: a fresh branch off the default branch's head,
// the row (opening) before any Bitbucket write, the marker commit (a PR
// needs a change), the PR with the default reviewers, the row open.
func (r *run) open(ctx context.Context, fs []store.Finding) (*store.PR, error) {
	project, repo := r.scan.Project, r.scan.Repo
	ref, err := r.bb.DefaultBranch(ctx, project, repo)
	if err != nil {
		return nil, fmt.Errorf("read default branch: %w", err)
	}
	target := strings.TrimPrefix(ref, "refs/heads/")
	head, found, err := r.bb.BranchHead(ctx, project, repo, target)
	if err != nil {
		return nil, fmt.Errorf("read head of %s: %w", target, err)
	}
	if !found {
		return nil, fmt.Errorf("default branch %s has no head", target)
	}
	now := r.clock.Now()
	date := now.Local().Format("2006-01-02")
	branch, err := r.freeBranch(ctx, BranchPrefix+date)
	if err != nil {
		return nil, err
	}
	rowID, err := store.InsertPR(ctx, r.db, store.NewPR{
		TeamSlug: r.team.Slug, Project: project, Repo: repo, Branch: branch, CommitID: head,
	}, now)
	if err != nil {
		return nil, err
	}
	if err := r.bb.CreateBranch(ctx, project, repo, branch, head); err != nil {
		return nil, fmt.Errorf("create branch %s: %w", branch, err)
	}
	// Named after the row, never reused: a merged report PR leaves its
	// marker on the default branch, and a new file needs no source commit.
	marker := ".maloney/security-scan-" + date + "-" + strconv.FormatInt(rowID, 10) + ".md"
	lang := r.team.Language
	if _, err := r.bb.EditFile(ctx, project, repo, branch, marker, "", "chore: security scan marker "+date,
		markerContent(lang, date)); err != nil {
		return nil, fmt.Errorf("commit marker: %w", err)
	}
	pr := bitbucket.NewPR{
		Title:       prTitle(lang, date),
		Description: prDescription(lang, factsOf(r.scan, len(fs), fits(fs, r.max), marker)),
		FromBranch:  branch,
		ToBranch:    target,
		Reviewers:   r.reviewers(ctx, branch, target),
	}
	prID, err := r.bb.CreatePR(ctx, project, repo, pr)
	if s := bitbucket.Status(err); s >= 400 && s < 500 && s != http.StatusUnauthorized && s != http.StatusForbidden &&
		len(pr.Reviewers) > 0 {
		// A reviewer Bitbucket refuses (no access, deleted) fails the whole
		// create: once more without any.
		r.log.WarnContext(ctx, "report_pr_reviewers_refused", "reviewers", len(pr.Reviewers), "status", s, logging.Err(err))
		pr.Reviewers = nil
		prID, err = r.bb.CreatePR(ctx, project, repo, pr)
	}
	if err != nil {
		return nil, fmt.Errorf("create PR from %s: %w", branch, err)
	}
	if err := store.SetPROpened(ctx, r.db, rowID, prID); err != nil {
		return nil, err
	}
	r.log.InfoContext(ctx, "report_pr_opened", "pr", prID, "branch", branch, "reviewers", len(pr.Reviewers))
	return &store.PR{ID: rowID, TeamSlug: r.team.Slug, Project: project, Repo: repo, Branch: branch,
		CommitID: head, PRID: &prID, State: store.PROpen, CreatedAt: now}, nil
}

// freeBranch is base, or base-2 .. base-<maxBranchTries> when base exists:
// a branch already there is never reused, whatever it holds (an earlier
// report PR's, a crashed attempt's). The suffix keeps BranchPrefix.
func (r *run) freeBranch(ctx context.Context, base string) (string, error) {
	for i := 1; i <= maxBranchTries; i++ {
		name := base
		if i > 1 {
			name = base + "-" + strconv.Itoa(i)
		}
		_, found, err := r.bb.BranchHead(ctx, r.scan.Project, r.scan.Repo, name)
		if err != nil {
			return "", fmt.Errorf("read branch %s: %w", name, err)
		}
		if !found {
			return name, nil
		}
	}
	return "", fmt.Errorf("branches %s to -%d all exist", base, maxBranchTries)
}

// reviewers are the repo's default reviewers for the PR, the bot left out;
// none when they cannot be read (the PR then reaches nobody by default, so
// it is logged).
func (r *run) reviewers(ctx context.Context, from, to string) []string {
	project, repo := r.scan.Project, r.scan.Repo
	info, err := r.bb.RepoInfo(ctx, project, repo)
	if err != nil {
		r.log.WarnContext(ctx, "report_reviewers_unreadable", logging.Err(err))
		return nil
	}
	names, err := r.bb.DefaultReviewers(ctx, project, repo, info.ID, from, to)
	if err != nil {
		r.log.WarnContext(ctx, "report_reviewers_unreadable", logging.Err(err))
		return nil
	}
	bot := r.bb.BotUsername()
	var out []string
	for _, u := range names {
		if !strings.EqualFold(u, bot) {
			out = append(out, u)
		}
	}
	return out
}

// post posts one comment per finding into the PR, held being the findings
// it holds, and marks each reported right after, so a crash re-posts at most
// the one comment in flight. A finding the PR already holds (by id, or
// overlapping one of its findings: same file, a shared evidence line) is not
// posted again but linked to the comment that holds it, so it stops coming
// back; a link takes no comment slot. Once the PR's comments reach the cap,
// the rest is left (Result.Left). Only a posted comment holds a slot: a
// failed one is skipped and the next finding takes the slot, so a comment
// Bitbucket refuses every time cannot keep the PR empty. The failed finding
// stays unreported, for a later call to retry when a slot is free, until
// Bitbucket refused it store.MaxCommentFailures times (countRefusal): then
// it is given up and no longer posted.
func (r *run) post(ctx context.Context, p *store.PR, held, fs []store.Finding) error {
	slots := r.max - commentCount(held)
	var failed []error
	for _, f := range fs {
		if ctx.Err() != nil {
			failed = append(failed, ctx.Err())
			break
		}
		if f.ScanPRID != nil && *f.ScanPRID == p.ID {
			continue
		}
		if commentID, ok := heldComment(held, f); ok {
			if err := store.MarkReported(ctx, r.db, f.ID, p.ID, commentID, r.clock.Now()); err != nil {
				return err
			}
			r.log.InfoContext(ctx, "finding_linked", "finding", f.ID, "comment", commentID)
			r.res.Linked++
			continue
		}
		if r.res.Posted >= slots {
			r.res.Left++
			continue
		}
		link := r.bb.BrowseURL(f.Project, f.Repo, f.File, r.scan.CommitID, f.Line)
		text := renderComment(r.team.Language, f, link, r.scan.CommitID)
		id, _, err := r.bb.PostPRComment(ctx, f.Project, f.Repo, *p.PRID, text)
		if err != nil {
			r.log.WarnContext(ctx, "finding_comment_failed", "finding", f.ID, "pr", *p.PRID, logging.Err(err))
			failed = append(failed, fmt.Errorf("finding %d: %w", f.ID, err))
			r.res.Failed++
			if err := r.countRefusal(ctx, f, *p.PRID, err); err != nil {
				return err
			}
			continue
		}
		commentID := int64(id)
		if err := store.MarkReported(ctx, r.db, f.ID, p.ID, commentID, r.clock.Now()); err != nil {
			return err
		}
		r.log.InfoContext(ctx, "finding_reported", "finding", f.ID, "pr", *p.PRID, "comment", commentID)
		f.CommentID = &commentID
		held = append(held, f)
		r.res.Posted++
	}
	if len(failed) > 0 && r.res.Posted == 0 && r.res.Linked == 0 {
		return fmt.Errorf("post findings to PR #%d: %w", *p.PRID, errors.Join(failed...))
	}
	return nil
}

// countRefusal counts a failed comment against its finding when Bitbucket
// refused the request itself (refusedRequest); the store.MaxCommentFailures-th
// gives the finding up, logged at ERROR. Any other failure says nothing about
// the finding and counts nothing.
func (r *run) countRefusal(ctx context.Context, f store.Finding, prID int, cause error) error {
	if !refusedRequest(cause) {
		return nil
	}
	n, err := store.FailComment(ctx, r.db, f.ID)
	if err != nil {
		return err
	}
	if n >= store.MaxCommentFailures {
		r.log.ErrorContext(ctx, "finding_comment_given_up", "finding", f.ID, "file", f.File, "pr", prID,
			"failures", n, "status", bitbucket.Status(cause))
	}
	return nil
}

// refusedRequest reports whether Bitbucket answered with a 4xx that refuses
// the request as sent: not 401 or 403 (the token), 408 (a timeout) or 429 (a
// rate limit), which lift on their own or by an operator. A transport error
// or a 5xx is no refusal.
func refusedRequest(err error) bool {
	s := bitbucket.Status(err)
	switch s {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return s >= 400 && s < 500
}

// heldComment is the comment of a finding in held that f overlaps.
func heldComment(held []store.Finding, f store.Finding) (int64, bool) {
	for _, h := range held {
		if h.CommentID != nil && scan.Overlaps(h.File, h.EvidenceHashes, f.File, f.EvidenceHashes) {
			return *h.CommentID, true
		}
	}
	return 0, false
}
