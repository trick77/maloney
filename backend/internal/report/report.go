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
// (ClientFor in production); Log nil discards.
type Deps struct {
	DB        *sql.DB
	Bitbucket func(team *config.Team) (Bitbucket, error)
	Clock     Clock
	Log       *slog.Logger
}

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

// Reporter is Report bound to its deps, for a caller that wants an
// interface Report(ctx, team, scanID) error.
type Reporter struct{ deps Deps }

// New binds Report to deps.
func New(deps Deps) *Reporter { return &Reporter{deps: deps} }

// Report is the package Report on r's deps.
func (r *Reporter) Report(ctx context.Context, team *config.Team, scanID int64) error {
	return Report(ctx, r.deps, team, scanID)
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
// has none live. Nothing to post opens nothing. Safe to call again at any
// point, a crash included: each finding is marked reported right after its
// comment, and the PR row is written before Bitbucket is asked to open it.
// A comment that fails is logged and left for the next call; the error is
// for when nothing could be posted at all.
func Report(ctx context.Context, d Deps, team *config.Team, scanID int64) error {
	log := d.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	log = log.With("team", team.Slug)
	clock := d.Clock
	if clock == nil {
		clock = SystemClock{}
	}
	sc, err := store.GetScan(ctx, d.DB, scanID)
	if err != nil {
		return err
	}
	if sc == nil {
		return fmt.Errorf("report scan %d: %w", scanID, store.ErrNotFound)
	}
	if sc.TeamSlug != team.Slug {
		return fmt.Errorf("report scan %d: scan of team %s, not %s", scanID, sc.TeamSlug, team.Slug)
	}
	bb, err := d.Bitbucket(team)
	if err != nil {
		return fmt.Errorf("report scan %d: %w", scanID, err)
	}
	r := &run{db: d.DB, bb: bb, clock: clock, team: team, scan: sc,
		log: log.With("project", sc.Project, "repo", sc.Repo, "scan", scanID)}
	return r.report(ctx)
}

// run is one Report call.
type run struct {
	db    *sql.DB
	bb    Bitbucket
	clock Clock
	team  *config.Team
	scan  *store.Scan
	log   *slog.Logger
}

func (r *run) report(ctx context.Context) error {
	live, err := store.LivePR(ctx, r.db, r.team.Slug, r.scan.Project, r.scan.Repo)
	if err != nil {
		return err
	}
	if live != nil {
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
	if len(fs) == 0 {
		return nil
	}
	if live == nil {
		if live, err = r.open(ctx, len(fs)); err != nil {
			return err
		}
	}
	return r.post(ctx, live, fs)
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
func (r *run) open(ctx context.Context, n int) (*store.PR, error) {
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
		Description: prDescription(lang, n, r.scan.CommitID, marker),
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

// post posts one comment per finding into the PR and marks each reported
// right after, so a crash re-posts at most the one comment in flight. A
// finding the PR already holds (by id, or overlapping one of its findings:
// same file, a shared evidence line) is not posted again but linked to the
// comment that holds it, so it stops coming back.
func (r *run) post(ctx context.Context, p *store.PR, fs []store.Finding) error {
	held, err := store.PRFindings(ctx, r.db, p.ID)
	if err != nil {
		return err
	}
	posted, linked := 0, 0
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
			linked++
			continue
		}
		link := r.bb.BrowseURL(f.Project, f.Repo, f.File, r.scan.CommitID, f.Line)
		text := renderComment(r.team.Language, f, link, r.scan.CommitID)
		id, _, err := r.bb.PostPRComment(ctx, f.Project, f.Repo, *p.PRID, text)
		if err != nil {
			r.log.WarnContext(ctx, "finding_comment_failed", "finding", f.ID, "pr", *p.PRID, logging.Err(err))
			failed = append(failed, fmt.Errorf("finding %d: %w", f.ID, err))
			continue
		}
		commentID := int64(id)
		if err := store.MarkReported(ctx, r.db, f.ID, p.ID, commentID, r.clock.Now()); err != nil {
			return err
		}
		r.log.InfoContext(ctx, "finding_reported", "finding", f.ID, "pr", *p.PRID, "comment", commentID)
		f.CommentID = &commentID
		held = append(held, f)
		posted++
	}
	if len(failed) > 0 && posted == 0 && linked == 0 {
		return fmt.Errorf("post findings to PR #%d: %w", *p.PRID, errors.Join(failed...))
	}
	return nil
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
