package run

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/prompts"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// MaxFailures is the failures in a row at one cursor (failed model calls,
// clone or read failures) that abandon a scan with EndTooManyFailures.
const MaxFailures = 3

// The token budgets beside the chunk's: the profile call shows a share of
// it, a judge call as much.
const profileShare = 4

// scanRun is a running scan with its clone opened at the scan's commit.
type scanRun struct {
	scan *store.Scan
	repo gitrepo.Repo
	tree *gitrepo.Tree
	// plan is the whole repo: the profile, the judge and the language notes
	// use it whatever the scan reads.
	plan *files.Plan
	// notes are the team notes at the scan's commit: every scan and judge call
	// shows them, a resumed one the same; the profile call does not.
	notes scan.Notes
	// list are the plan's files the scan reads, in the plan's order; its
	// cursor counts in it (newList, resumeList). forget is newList's.
	list   []string
	forget []string
	// readable is how many of the plan's files a scan may read (readable).
	readable int
	// quiet are the quiet ones among them (store.Scan.QuietFiles).
	quiet []string
	// known is the repository profile a scan about to start takes over
	// (knownProfile), nil for none.
	known *string
}

func (sr *scanRun) close() {
	if sr.tree != nil {
		_ = sr.tree.Close()
	}
}

// resume works the team's running scan: ended when its repo is no longer
// the team's or no longer on the forge, or its branch is gone; else it goes
// on at the commit it started on, wherever the branch head is now, so a repo
// pushed to daily still gets scanned to the end (the next scan takes the new
// head). The clone is fetched only when it no longer holds that commit: a
// fetch prunes the old commit. When the fetch brings another commit the scan
// can no longer go on and is replaced by one at it (EndHeadMoved). A fetch
// needed while the repo has no HTTP clone URL ends the day as
// errForgeFailed, counted as no failure. Its cursor is reset when the
// files it reads (resumeList) hash differently at the same commit.
func (w *dayWork) resume(ctx context.Context, s *store.Scan) error {
	ctx = forge.WithScan(ctx, s.ID)
	repo := gitrepo.Repo{Team: w.team.Slug, Project: s.Project, Slug: s.Repo}
	if !w.held[keyOf(s.Project, s.Repo)] && !w.unlisted[strings.ToUpper(s.Project)] {
		return w.endScan(ctx, s, repo, store.ScanAbandoned, store.EndRepoGone)
	}
	if held, err := w.stillHeld(ctx, s.Project, s.Repo); err != nil {
		return err
	} else if !held {
		return w.endScan(ctx, s, repo, store.ScanAbandoned, store.EndRepoGone)
	}
	info, err := w.fg.RepoInfo(ctx, s.Project, s.Repo)
	if forge.Status(err) == http.StatusNotFound {
		return w.endScan(ctx, s, repo, store.ScanAbandoned, store.EndRepoGone)
	}
	if err != nil {
		return w.forgeFailure(ctx, s, repo, "repo_info", err)
	}
	if info.Archived {
		return w.endScan(ctx, s, repo, store.ScanAbandoned, store.EndRepoGone)
	}
	_, found, err := w.fg.BranchHead(ctx, s.Project, s.Repo, s.Branch)
	if err != nil {
		return w.forgeFailure(ctx, s, repo, "branch_head", err)
	}
	if !found {
		return w.endScan(ctx, s, repo, store.ScanAbandoned, store.EndBranchGone)
	}
	if have, err := w.cloneHead(ctx, repo); err != nil || have != s.CommitID {
		if info.CloneURL == "" {
			// The forge offers no HTTP clone URL right now: nothing the scan
			// did, so no failure is counted; the day ends and the next one
			// tries again.
			w.r.log.WarnContext(ctx, "scan_forge_failed", "project", s.Project, "repo", s.Repo, "scan", s.ID,
				"step", "clone_url", logging.Err(forge.ErrNoHTTPClone))
			return errForgeFailed
		}
		commit, st, err := w.fetch(ctx, repo, info.CloneURL, s.Branch)
		w.recordFetch(ctx, repo, &s.ID, st, err)
		switch {
		case errors.Is(err, gitrepo.ErrTooLarge):
			return w.endScan(ctx, s, repo, store.ScanTooLarge, store.EndTooLarge)
		case errors.Is(err, gitrepo.ErrBranchNotFound):
			return w.endScan(ctx, s, repo, store.ScanAbandoned, store.EndBranchGone)
		case err != nil:
			return w.gitFailure(ctx, s, repo, "fetch", err)
		case commit != s.CommitID:
			// The clone lost the scan's commit and the branch moved on.
			return w.replace(ctx, s, repo, commit)
		}
	}
	sr, err := w.open(ctx, repo, s.CommitID)
	if err != nil {
		return w.gitFailure(ctx, s, repo, "open", err)
	}
	known, err := store.KnownFiles(ctx, w.r.d.DB, s.TeamSlug, s.Project, s.Repo)
	if err != nil {
		sr.close()
		return err
	}
	// The quiet files it started with, not those with a finding now: one
	// resolved or muted meanwhile would change the list and void the cursor.
	claimed := map[string]bool{}
	for _, p := range s.QuietFiles {
		claimed[p] = true
	}
	relist := func() {
		from, quiet := readable(sr.plan, claimed)
		sr.readable, sr.quiet, sr.list = len(from), quiet, resumeList(from, known, s.ID)
	}
	relist()
	if files.HashPaths(sr.list) != s.OrderHash {
		// A release changed the patterns: what turned quiet with it may have a
		// finding.
		open, err := store.OpenFindings(ctx, w.r.d.DB, s.TeamSlug, s.Project, s.Repo)
		if err != nil {
			sr.close()
			return err
		}
		maps.Copy(claimed, claimedFiles(open, nil, known))
		relist()
		if err := store.ResetCursor(ctx, w.r.d.DB, s.ID, store.ScanList{OrderHash: files.HashPaths(sr.list), FilesTotal: len(sr.list),
			FilesUnchanged: sr.readable - len(sr.list), FilesClientUnread: len(sr.plan.Files) - sr.readable, QuietFiles: sr.quiet},
			w.r.now()); err != nil {
			sr.close()
			return err
		}
		w.r.log.InfoContext(ctx, "scan_order_changed", "project", s.Project, "repo", s.Repo, "scan", s.ID)
		if s, err = store.GetScan(ctx, w.r.d.DB, s.ID); err != nil || s == nil {
			sr.close()
			return cmp.Or(err, errors.New("running scan vanished"))
		}
	}
	sr.scan = s
	w.r.log.InfoContext(ctx, "scan_resumed", "project", s.Project, "repo", s.Repo, "scan", s.ID,
		"next_index", s.NextIndex)
	return w.work(ctx, sr)
}

// replace ends the running scan, whose commit the clone no longer holds,
// and starts one at commit, the one fetched in its place, the repo's open
// findings checked against it (fixedAt).
func (w *dayWork) replace(ctx context.Context, s *store.Scan, repo gitrepo.Repo, commit string) error {
	db := w.r.d.DB
	sr, fixed, err := w.openNew(ctx, repo, commit)
	if err != nil {
		return w.gitFailure(ctx, s, repo, "open", err)
	}
	id, err := store.ReplaceScan(ctx, db, s.ID, store.EndHeadMoved, sr.newScan(s.Branch, commit, fixed), w.r.now())
	if err != nil {
		sr.close()
		return err
	}
	if sr.scan, err = store.GetScan(ctx, db, id); err != nil || sr.scan == nil {
		sr.close()
		return cmp.Or(err, fmt.Errorf("scan %d vanished", id))
	}
	w.worked = true
	w.r.log.InfoContext(ctx, "scan_replaced", "project", s.Project, "repo", s.Repo, "old_scan", s.ID, "scan", id,
		"commit", shortSHA(commit))
	w.logResolved(ctx, sr.scan, fixed, store.ResolvedGone)
	return w.work(ctx, sr)
}

// work scans the running scan from its cursor while calls and money remain:
// the profile first, unless it took one over (knownProfile), before its first
// chunk with something to show, then chunk by chunk. At the last chunk, or once Scan.MaxChunksPerRepo chunks were
// answered and the file they ended in is read whole (store.EndChunkLimit), it
// completes the scan, judged and reported whatever the day spent; when the
// calls or the day's money run out first (spent), it judges what was found
// so far and leaves the scan running. A scan whose row vanished meanwhile
// ended (vanished).
func (w *dayWork) work(ctx context.Context, sr *scanRun) error {
	id, repo := sr.scan.ID, sr.repo
	ctx = forge.WithScan(ctx, id)
	return w.vanished(ctx, id, repo, w.scanWork(ctx, sr))
}

func (w *dayWork) scanWork(ctx context.Context, sr *scanRun) error {
	defer sr.close()
	r, s := w.r, sr.scan
	db := r.d.DB
	paths := sr.list
	if len(paths) > 0 {
		// A scan with nothing to read is no work: it does not take one of the
		// day's repos from another.
		if err := store.SetDayScan(ctx, db, w.team.Slug, w.day, s.ID); err != nil {
			return err
		}
		w.scanned[keyOf(s.Project, s.Repo)] = true
	}
	cost := chunk.RenderedCost(r.count)
	cur := chunk.Cursor{Index: s.NextIndex, Line: s.NextLine}
	for {
		if cur.Index >= len(paths) {
			return w.complete(ctx, sr, len(paths), "")
		}
		if s.ChunksScanned >= r.d.Scan.MaxChunksPerRepo && cur.Line <= 1 {
			// The order puts entry points first: what the cap cuts is the
			// tail, and the scan completes with what it has. It cuts between
			// files only: a file cut open is read again from its first line, and
			// with changed files in front of it in every scan never to its end.
			// files.MaxFileSize bounds what that adds: at the default
			// ChunkTokens 1 MiB of code is 3 chunks, of blank lines 22, one of
			// them within the cap.
			return w.complete(ctx, sr, cur.Index, store.EndChunkLimit)
		}
		if limit, err := w.spent(ctx); err != nil {
			return err
		} else if limit != "" {
			_, err := w.judgeAll(ctx, sr, false)
			return err
		}
		ch, err := chunk.Build(ctx, paths, cur, r.d.Scan.ChunkTokens, cost, chunk.SourceReader(sr.tree), 0)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			sr.close()
			return w.gitFailure(ctx, s, sr.repo, "read", err)
		}
		if len(ch.Files) == 0 {
			// Only skipped or empty files: nothing to ask about, so the
			// cursor and the counters move without a call row.
			if err := store.AdvanceCursor(ctx, db, s.ID, store.Advance{Next: ch.Next, Done: ch.Done,
				Scanned: ch.Scanned, Skipped: len(ch.Skipped), Read: readFiles(sr.tree, ch)}, r.now()); err != nil {
				return err
			}
			if ch.Done {
				return w.complete(ctx, sr, len(paths), "")
			}
			cur = ch.Next
			continue
		}
		if s.RepoProfile == nil {
			if err := w.profile(ctx, sr); err != nil || s.RepoProfile == nil {
				// No error and no profile: the tree broke and that failure
				// abandoned the scan. The day goes on without it.
				return err
			}
			// The profile call may have used up the day: asked again before the
			// chunk's.
			continue
		}
		repoName := s.Project + "/" + s.Repo + " @ " + s.CommitID
		prompt := scan.RenderScanPrompt(prompts.SecurityScan, repoName, storedProfile(s), sr.notes,
			sr.plan.Ecosystems(chunkPaths(ch.Files)), ch.Files)
		res := scan.Scan(ctx, w.asker, scan.Request{Prompt: prompt})
		w.worked = true
		site := w.callSite(s)
		call := store.ScanCall(site, res)
		if ctx.Err() != nil {
			// Shutdown: the call goes in the ledger, but counts as no failure.
			_, _ = store.InsertCall(context.WithoutCancel(ctx), db, call)
			return ctx.Err()
		}
		if res.Outcome != llm.OutcomeOK {
			n, err := w.modelFailure(ctx, s, call, res.Outcome, res.Err, "scan_call_failed")
			if err != nil {
				return err
			}
			if n >= MaxFailures {
				sr.close()
				if err := w.endScan(ctx, s, sr.repo, store.ScanAbandoned, store.EndTooManyFailures); err != nil {
					return err
				}
			}
			return errModelFailed
		}
		ans := scan.Settle(res.Findings, scan.IndexFiles(ch.Files))
		marks, err := w.marks(ctx, s, ans.Kept)
		if err != nil {
			return err
		}
		ids, err := store.CommitChunk(ctx, db, store.ChunkWrite{
			Site: store.FindingSite{ScanID: s.ID, TeamSlug: w.team.Slug, Project: s.Project, Repo: s.Repo, Day: w.day,
				FileOIDs: fileOIDs(sr.tree, ch.Files)},
			Call: call, Answer: ans, Marks: marks, Next: ch.Next, Done: ch.Done, Scanned: ch.Scanned, Skipped: len(ch.Skipped),
			Read: readFiles(sr.tree, ch),
		}, r.now())
		if err != nil {
			w.keepCalls(ctx, s.ID, call)
			return err
		}
		for _, id := range ids.Reopened {
			r.log.InfoContext(ctx, "finding_reopened", "project", s.Project, "repo", s.Repo, "scan", s.ID, "finding", id)
		}
		s.ChunksScanned++
		r.log.InfoContext(ctx, "chunk_scanned", "project", s.Project, "repo", s.Repo, "scan", s.ID,
			"index", cur.Index, "files", len(ch.Files), "kept", len(ans.Kept), "repeats", len(ans.Repeats),
			"dropped", len(ans.Dropped), "muted", len(marks.Muted), "known", len(marks.RepeatOf))
		if ch.Done {
			return w.complete(ctx, sr, len(paths), "")
		}
		cur = ch.Next
	}
}

// fileOIDs are the blob ids of the chunk's files, by path.
func fileOIDs(tree *gitrepo.Tree, fs []chunk.File) map[string]string {
	out := map[string]string{}
	for _, f := range fs {
		if e, ok := tree.Entry(f.Path); ok {
			out[f.Path] = e.OID()
		}
	}
	return out
}

// readFiles are the files the chunk finished, with their blob ids from the
// tree, as fileOIDs has them for the findings.
func readFiles(tree *gitrepo.Tree, ch chunk.Chunk) []store.ReadFile {
	var out []store.ReadFile
	for _, p := range ch.Finished {
		if e, ok := tree.Entry(p); ok {
			out = append(out, store.ReadFile{Path: p, OID: e.OID()})
		}
	}
	return out
}

func (w *dayWork) callSite(s *store.Scan) store.CallSite {
	id := s.ID
	return store.CallSite{TeamSlug: w.team.Slug, Project: s.Project, Repo: s.Repo, ScanID: &id, Day: w.day}
}

// storedProfile is the scan's repository profile as prompt text, "" for
// none or an empty one.
func storedProfile(s *store.Scan) string {
	if s.RepoProfile == nil {
		return ""
	}
	return profileText(*s.RepoProfile)
}

// profileText is a stored profile as prompt text, "" for an empty one.
func profileText(profile string) string {
	p, ok := scan.ParseProfile(profile)
	if !ok {
		return ""
	}
	return scan.RenderProfile(p)
}

// knownProfile is the repo's profile as its scans know it (store.LastProfile),
// nil when none says anything or it is due again (cutoff): how a repository
// protects itself changes rarely, and the profile's call would take one from
// the day of a scan that may need no more than one.
func (w *dayWork) knownProfile(ctx context.Context, repo gitrepo.Repo) (*string, error) {
	profile, at, err := store.LastProfile(ctx, w.r.d.DB, repo.Team, repo.Project, repo.Slug)
	if err != nil || !at.After(w.r.cutoff()) || profileText(profile) == "" {
		return nil, err
	}
	return &profile, nil
}

func chunkPaths(fs []chunk.File) []string {
	var out []string
	for _, f := range fs {
		if !slices.Contains(out, f.Path) {
			out = append(out, f.Path)
		}
	}
	return out
}

// errModelFailed ends the team's day as store.DayModelFailed: a model call
// failed, and the next call would most likely fail the same way. The scan
// goes on at its cursor the next day, so the failures in a row that abandon
// it fall on separate days.
var errModelFailed = errors.New("model call failed")

// modelFailure records a failed profile or scan call: as a failure at the
// cursor (FailChunk with the call's row) when it counts, else the call's row
// alone. Returns the failures in a row now, 0 when it did not count.
func (w *dayWork) modelFailure(ctx context.Context, s *store.Scan, call store.Call, o llm.Outcome, cause error,
	event string) (int, error) {
	n := 0
	if countsAsFailure(o, cause) {
		var err error
		if n, err = store.FailChunk(ctx, w.r.d.DB, s.ID, &call, w.r.now()); err != nil {
			w.keepCalls(ctx, s.ID, call)
			return 0, err
		}
	} else if _, err := store.InsertCall(ctx, w.r.d.DB, call); err != nil {
		return 0, err
	}
	w.r.log.WarnContext(ctx, event, "project", s.Project, "repo", s.Repo, "scan", s.ID, "outcome", o.String(),
		"attempt", n, logging.Err(cause))
	return n, nil
}

// countsAsFailure reports whether a failed model call counts towards
// abandoning the scan: not when the gateway refused the call for reasons of
// its own, a rate limit, a refused key (401/403) or a key's budget cap (as
// llm classifies it: "budget" in the error), which say nothing about the
// repo and lift by waiting or by an operator.
func countsAsFailure(o llm.Outcome, err error) bool {
	if o == llm.OutcomeRateLimited || errors.Is(err, llmwire.ErrAuth) {
		return false
	}
	var api *llmwire.APIError
	if errors.As(err, &api) && strings.Contains(strings.ToLower(api.Code+" "+api.Type+" "+api.Message), "budget") {
		return false
	}
	return true
}

// profile makes the scan's first call, the repository profile, from the files
// of the whole repo that tell most (scan.SelectProfileFiles), also when the
// scan reads only some, and stores it with its call row in one transaction. A failed call stores no profile and
// ends the day (errModelFailed), so the next day asks again; the
// MaxFailures-th failure in a row stores the empty profile instead, and the
// scan goes on without one. A read failure that abandoned the scan (gitFailure)
// returns nil and leaves s.RepoProfile nil.
func (w *dayWork) profile(ctx context.Context, sr *scanRun) error {
	r, s := w.r, sr.scan
	shown, err := scan.SelectProfileFiles(ctx, sr.plan, sr.tree, max(1, r.d.Scan.ChunkTokens/profileShare), r.count)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		sr.close()
		return w.gitFailure(ctx, s, sr.repo, "profile_read", err)
	}
	repoName := s.Project + "/" + s.Repo + " @ " + s.CommitID
	res := scan.Profile(ctx, w.asker, scan.ProfileRequest{
		Prompt: scan.RenderProfilePrompt(prompts.SecurityProfile, repoName, shown)})
	w.worked = true
	call := store.ProfileCall(w.callSite(s), res)
	if ctx.Err() != nil {
		_, _ = store.InsertCall(context.WithoutCancel(ctx), r.d.DB, call)
		return ctx.Err()
	}
	profile := res.JSON
	if res.Outcome != llm.OutcomeOK {
		n, err := w.modelFailure(ctx, s, call, res.Outcome, res.Err, "profile_failed")
		if err != nil {
			return err
		}
		if n < MaxFailures {
			return errModelFailed
		}
		profile = scan.RepoProfile{}.JSON()
		if err := store.SetRepoProfile(ctx, r.d.DB, s.ID, profile); err != nil {
			return err
		}
		s.RepoProfile = &profile
		r.log.WarnContext(ctx, "profile_given_up", "project", s.Project, "repo", s.Repo, "scan", s.ID, "attempt", n)
		return errModelFailed
	}
	if err := storeProfile(ctx, r.d.DB, s.ID, call, profile); err != nil {
		w.keepCalls(ctx, s.ID, call)
		return err
	}
	s.RepoProfile = &profile
	return nil
}

// storeProfile stores the profile call's row and the scan's profile in one
// transaction.
func storeProfile(ctx context.Context, db *sql.DB, scanID int64, call store.Call, profile string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := store.InsertCall(ctx, tx, call); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := store.SetRepoProfile(ctx, tx, scanID, profile); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// keepCalls records the calls on their own after the write that held them
// failed because the scan's rows were purged meanwhile (its claim removed):
// the rollback took the paid calls' rows with it, and the ledger keeps every
// call. calls holds no key on scans, so the rows keep the purged scan's id.
// When the scan is still there the failure was another, and nothing is
// written.
func (w *dayWork) keepCalls(ctx context.Context, scanID int64, calls ...store.Call) {
	ctx = context.WithoutCancel(ctx)
	if s, err := store.GetScan(ctx, w.r.d.DB, scanID); err != nil || s != nil {
		return
	}
	if err := store.InsertCalls(ctx, w.r.d.DB, calls); err != nil {
		w.r.log.ErrorContext(ctx, "calls_lost", "scan", scanID, "calls", len(calls), logging.Err(err))
	}
}

// marks matches an answer's kept findings against what the repo already
// knows: a mute makes one muted; else an earlier finding of the same file
// makes it a repeat of that row (repeatTarget when it overlaps several). A
// mute wins over any row. Earlier means judged in any scan, or
// unjudged in this one (a window's overlap, a cursor reset, a later chunk
// quoting the same lines): the judge rates that row once, and the repeat
// follows it. An unjudged row of an ended scan is never judged, so it is
// none. A resolved row is known like any other: the repeat reopens it.
func (w *dayWork) marks(ctx context.Context, s *store.Scan, kept []scan.Finding) (store.AnswerMarks, error) {
	var marks store.AnswerMarks
	if len(kept) == 0 {
		return marks, nil
	}
	db := w.r.d.DB
	mutes, err := store.RepoMutes(ctx, db, w.team.Slug, s.Project, s.Repo)
	if err != nil {
		return marks, err
	}
	var known []store.Finding
	var seen []string
	for _, f := range kept {
		if slices.Contains(seen, f.File) {
			continue
		}
		seen = append(seen, f.File)
		rows, err := store.FileFindings(ctx, db, w.team.Slug, s.Project, s.Repo, f.File, store.FindingCritical,
			store.FindingNotCritical, store.FindingJudgedDropped, store.FindingUnjudged)
		if err != nil {
			return marks, err
		}
		for _, row := range rows {
			if row.Status != store.FindingUnjudged || row.ScanID == s.ID {
				known = append(known, row)
			}
		}
	}
	statusOf := map[int64]string{}
	for _, row := range known {
		statusOf[row.ID] = row.Status
	}
	muted := scan.MatchKnown(kept, store.KnownMutes(mutes))
	repeats := scan.MatchKnown(kept, store.KnownFindings(known))
	for i := range kept {
		switch {
		case len(muted[i]) > 0:
			marks.Muted = append(marks.Muted, i)
		case len(repeats[i]) > 0:
			if marks.RepeatOf == nil {
				marks.RepeatOf = map[int]int64{}
			}
			marks.RepeatOf[i] = repeatTarget(repeats[i], statusOf)
		}
	}
	return marks, nil
}

// repeatRank orders the statuses of the rows a finding may repeat. A repeat
// follows its row's verdict, so the row that can still be reported wins: a
// critical one first; then an unjudged one of this scan, which the judge may
// yet rate critical; then not critical; a dropped one last. A finding that
// overlaps a dropped row and a critical one is the critical flaw found again,
// not the dropped one.
var repeatRank = map[string]int{
	store.FindingCritical:      0,
	store.FindingUnjudged:      1,
	store.FindingNotCritical:   2,
	store.FindingJudgedDropped: 3,
}

// repeatTarget is the matched row a finding repeats: the best ranked
// status (repeatRank), the oldest row within it.
func repeatTarget(ids []int64, statusOf map[int64]string) int64 {
	return slices.MinFunc(ids, func(a, b int64) int {
		return cmp.Or(cmp.Compare(repeatRank[statusOf[a]], repeatRank[statusOf[b]]), cmp.Compare(a, b))
	})
}

// complete judges the scan's unjudged findings, puts the open ones it did not
// find again (notFoundAgain) to the judge once more (recheck), asks for patch
// proposals for the scan's own critical ones (proposeFixes), ends the scan
// completed, reports it and deletes its clone. read is the index the cursor
// stands at, every file before it done; reason the end reason: "" for a scan
// that reached the end of its list, store.EndChunkLimit for one cut at the
// chunk cap. A day that ends in here leaves the scan running, and the next
// one starts over here: what the model answered is stored, so it is asked only
// for the rest.
func (w *dayWork) complete(ctx context.Context, sr *scanRun, read int, reason string) error {
	r, s := w.r, sr.scan
	if ended, err := w.judgeAll(ctx, sr, true); err != nil || ended {
		return err
	}
	unseen, readErr, err := w.notFoundAgain(ctx, sr, read)
	if err != nil {
		return err
	}
	if readErr != nil {
		sr.close()
		return w.gitFailure(ctx, s, sr.repo, "resolve_read", readErr)
	}
	if ended, err := w.recheck(ctx, sr, unseen); err != nil || ended {
		return err
	}
	if err := w.proposeFixes(ctx, sr); err != nil {
		return err
	}
	if err := store.CompleteScan(ctx, r.d.DB, s.ID, reason, r.now()); err != nil {
		return err
	}
	w.worked = true
	r.log.InfoContext(ctx, "scan_completed", "project", s.Project, "repo", s.Repo, "scan", s.ID, "reason", reason,
		"chunks", s.ChunksScanned)
	sr.close()
	w.removeClone(ctx, sr.repo)
	return w.report(ctx, s, nil)
}

// report hands a completed scan to the Reporter, which posts what its repo
// has to post, mayOpen asked before it opens a PR (nil opens). The scan is
// recorded reported once every such finding was posted
// (store.ReportSettled), after a call that failed on its comments too. A failed or partial report with findings left is logged and
// left for the retry at the start of a later day (retryReports);
// it never fails the day. A report that opened a PR counts as one of the
// day's repos (Scan.MaxReposPerDay): the team got a PR to work on. One the
// comment cap stopped is no failure: its rest waits for the next PR, which a
// retry opens once the team closed this one.
func (w *dayWork) report(ctx context.Context, s *store.Scan, mayOpen report.Gate) error {
	r := w.r
	if r.d.Reporter == nil {
		return nil
	}
	ctx = forge.WithScan(ctx, s.ID)
	res, err := r.d.Reporter.Report(ctx, w.team, s.ID, mayOpen)
	if res.Opened {
		w.scanned[keyOf(s.Project, s.Repo)] = true
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	failed := err != nil
	if failed {
		r.log.ErrorContext(ctx, "report_failed", "project", s.Project, "repo", s.Repo, "scan", s.ID, logging.Err(err))
		if res.Failed == 0 {
			return nil
		}
	}
	return w.reportSettled(ctx, s, res, failed)
}

// reportSettled marks the scan reported once its report is settled, and
// logs a report that is not. Asked after a call whose comments all failed
// too (failed): the one that gives up the last finding left
// (store.MaxCommentFailures) is such a call, and leaves nothing to retry.
func (w *dayWork) reportSettled(ctx context.Context, s *store.Scan, res report.Result, failed bool) error {
	r := w.r
	settled, err := store.ReportSettled(ctx, r.d.DB, s.TeamSlug, s.Project, s.Repo, s.CommitID)
	if err != nil {
		return err
	}
	switch {
	case settled:
		return store.MarkScanReported(ctx, r.d.DB, s.ID, r.now())
	case failed:
	case res.Left > 0 && res.Failed == 0:
		if res.Opened || res.Posted > 0 {
			r.log.InfoContext(ctx, "report_capped", "project", s.Project, "repo", s.Repo, "scan", s.ID,
				"posted", res.Posted, "left", res.Left)
		}
	default:
		r.log.WarnContext(ctx, "report_incomplete", "project", s.Project, "repo", s.Repo, "scan", s.ID)
	}
	return nil
}

// retryReports reports again the team's completed scans whose report never
// went through, on repos the team still holds. Report is idempotent per
// finding, so a report that got halfway posts only the rest, and one the
// comment cap stopped opens the next PR once the team closed the full one.
// A retry opens a PR only for a scan of the default branch's head and while
// the day has a repo left (retryMayOpen): posting into a live PR is never
// held back. The rest of a scan the branch moved past (beyond report PR
// marker files) is held, not dropped: the rotation scans the new head, and
// that scan's report posts it, less what the new head fixed; from then on it
// is the one retried here (store.UnreportedScans). Until it completes this
// scan stays unreported, as a branch reset to its commit is skipped as
// unchanged and no other report would post the rest.
func (w *dayWork) retryReports(ctx context.Context) error {
	if w.r.d.Reporter == nil {
		return nil
	}
	scans, err := store.UnreportedScans(ctx, w.r.d.DB, w.team.Slug)
	if err != nil {
		return err
	}
	for i := range scans {
		s := &scans[i]
		if !w.held[keyOf(s.Project, s.Repo)] {
			continue
		}
		w.r.log.InfoContext(ctx, "report_retried", "project", s.Project, "repo", s.Repo, "scan", s.ID)
		if err := w.report(ctx, s, func(ctx context.Context) bool { return w.retryMayOpen(ctx, s) }); err != nil {
			return err
		}
	}
	return nil
}

// retryMayOpen is the Gate of a retried report. A new PR is opened only
// for a scan of the default branch's current head: a PR for a commit the
// repo moved past reports stale findings and, live, keeps the rotation off
// the new head. A head that differs from the scan's commit only in marker
// files (markersOnly) counts as the same: merging a report PR lands its marker
// file there, and the merged PR promised the rest a further one. Another head,
// none (the repo or the branch is gone), or one that, or whose changes,
// cannot be read holds the retry back for today (logged). A new PR counts as
// one of the day's repos, so it
// opens only while Scan.MaxReposPerDay is not reached, or when the repo is
// counted already; held back, the rest waits for a later day (logged). The
// team's running scan, resumed after the retries, counts as one of the
// day's repos from the start.
func (w *dayWork) retryMayOpen(ctx context.Context, s *store.Scan) bool {
	head, found, err := w.currentHead(ctx, s.Project, s.Repo)
	switch {
	case err != nil:
		w.retryHeld(ctx, s, "head_unreadable", err)
		return false
	case !found:
		w.r.log.InfoContext(ctx, "report_retry_held", "project", s.Project, "repo", s.Repo, "scan", s.ID,
			"reason", "head_gone")
		return false
	case head != s.CommitID:
		markersOnly, err := w.markersOnly(ctx, s, head)
		if err != nil {
			w.retryHeld(ctx, s, "changes_unreadable", err)
			return false
		}
		if !markersOnly {
			w.r.log.InfoContext(ctx, "report_retry_held", "project", s.Project, "repo", s.Repo, "scan", s.ID,
				"reason", "head_moved", "old_head", shortSHA(s.CommitID), "new_head", shortSHA(head))
			return false
		}
	}
	k := keyOf(s.Project, s.Repo)
	repos := len(w.scanned)
	if w.running != nil && !w.scanned[*w.running] {
		repos++
	}
	if w.scanned[k] || (w.running != nil && *w.running == k) || repos < w.r.d.Scan.MaxReposPerDay {
		return true
	}
	w.r.log.InfoContext(ctx, "report_retry_held", "project", s.Project, "repo", s.Repo, "scan", s.ID,
		"reason", "repo_limit")
	return false
}

// markersOnly reports whether every path changed between the scan's commit
// and head is a marker file of report.open: under forge.MarkerDir and not the
// team notes, which live there too but change what a scan and its verdicts
// rest on.
func (w *dayWork) markersOnly(ctx context.Context, s *store.Scan, head string) (bool, error) {
	paths, err := w.fg.ChangedPaths(ctx, s.Project, s.Repo, head, s.CommitID)
	if err != nil {
		return false, err
	}
	for _, p := range paths {
		if p == scan.NotesPath || !strings.HasPrefix(p, forge.MarkerDir) {
			return false, nil
		}
	}
	return true, nil
}

// retryHeld logs a retry held back for today on a forge error; silent on
// a shutdown.
func (w *dayWork) retryHeld(ctx context.Context, s *store.Scan, reason string, err error) {
	if ctx.Err() != nil {
		return
	}
	w.r.log.WarnContext(ctx, "report_retry_held", "project", s.Project, "repo", s.Repo, "scan", s.ID,
		"reason", reason, logging.Err(err))
}

// currentHead is the head of the repo's default branch; found is false when
// the repo or the branch is gone.
func (w *dayWork) currentHead(ctx context.Context, project, slug string) (head string, found bool, err error) {
	ref, err := w.fg.DefaultBranch(ctx, project, slug)
	if forge.Status(err) == http.StatusNotFound {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	head, found, err = w.fg.BranchHead(ctx, project, slug, strings.TrimPrefix(ref, "refs/heads/"))
	if forge.Status(err) == http.StatusNotFound {
		return "", false, nil
	}
	return head, found, err
}

// judgeAll judges the scan's unjudged findings (judgeRuns), at the scan's end
// (final) or at a day's.
func (w *dayWork) judgeAll(ctx context.Context, sr *scanRun, final bool) (ended bool, err error) {
	db := w.r.d.DB
	rows, err := store.ScanFindings(ctx, db, sr.scan.ID, store.FindingUnjudged)
	if err != nil || len(rows) == 0 {
		return false, err
	}
	cands, rowOf := store.CandidatesOf(rows)
	site := w.callSite(sr.scan)
	return w.judgeRuns(ctx, sr, cands, final, "judge_left_unfit", func(run scan.JudgeRun) error {
		return store.CommitJudgeRun(context.WithoutCancel(ctx), db, site, run, rowOf)
	})
}

// judgeRuns judges the candidates with scan.Judge, run after run: the
// candidates a run left unjudged (not shown, or after a failed call) go to
// the next. commit stores a run that made a call, on a shutdown too. A run
// that shows nothing means the first candidate files fit no call; the first
// file's candidates then move to the back, so files beyond the judge's file
// cap get their turn, until every file was in front once without progress
// (logged as event unfit). A failed call ends the judging of the day; at the
// scan's end (final) it is a failure at the cursor (judgeFailure). A read
// error (a broken reader, a neighbour that cannot be read) is a failure at the
// cursor too (gitFailure): before the MaxFailures-th it stops the day and the
// next start opens a fresh tree; the MaxFailures-th abandons the scan, and
// ended reports that.
func (w *dayWork) judgeRuns(ctx context.Context, sr *scanRun, cands []scan.Candidate, final bool, unfit string,
	commit func(run scan.JudgeRun) error) (ended bool, err error) {
	r, s := w.r, sr.scan
	deps := scan.JudgeDeps{Asker: w.asker, Plan: sr.plan, Read: chunk.SourceReader(sr.tree), Count: r.count}
	profile := storedProfile(s)
	site := w.callSite(s)
	pending := cands
	stalls := 0
	for len(pending) > 0 {
		run := r.judge(ctx, deps, scan.JudgeRequest{Candidates: pending, Profile: profile, Notes: sr.notes,
			Ecosystems: sr.plan.Ecosystems(candidateFiles(pending)), Budget: r.d.Scan.ChunkTokens})
		if len(run.Calls) > 0 {
			if err := commit(run); err != nil {
				w.keepCalls(ctx, s.ID, store.JudgeCalls(site, run)...)
				return false, err
			}
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if run.Err != nil {
			sr.close()
			if err := w.gitFailure(ctx, s, sr.repo, "judge_read", fmt.Errorf("judge scan %d: %w", s.ID, run.Err)); err != nil {
				return false, err
			}
			return true, nil
		}
		left := unjudged(pending, run)
		if n := len(run.Calls); n > 0 && run.Calls[n-1].Outcome != llm.OutcomeOK {
			last := run.Calls[n-1]
			r.log.WarnContext(ctx, "judge_call_failed", "project", s.Project, "repo", s.Repo, "scan", s.ID,
				"outcome", last.Outcome.String(), "unjudged", len(left), logging.Err(last.Err))
			if !final {
				return false, nil
			}
			return false, w.judgeFailure(ctx, s, len(left), last.Outcome, last.Err)
		}
		if len(run.Calls) == 0 || len(left) >= len(pending) {
			stalls++
			if stalls >= len(candidateFiles(pending)) {
				r.log.WarnContext(ctx, unfit, "project", s.Project, "repo", s.Repo, "scan", s.ID,
					"unjudged", len(pending))
				return false, nil
			}
			pending = rotateFirstFile(pending)
			continue
		}
		stalls = 0
		pending = left
	}
	return false, nil
}

// judgeFailure records a failed judge call at the scan's end as a failure at
// the cursor (FailChunk without a call row: the run's commit wrote it), unless
// it does not count (countsAsFailure), and ends the day as a model failure;
// the scan stays running at the end of its order, so the next start judges
// again. The MaxFailures-th in a row lets the scan complete with those
// findings unjudged: abandoning it would throw away every verdict and the
// whole scan with them.
func (w *dayWork) judgeFailure(ctx context.Context, s *store.Scan, unjudged int, o llm.Outcome, cause error) error {
	if !countsAsFailure(o, cause) {
		return errModelFailed
	}
	n, err := store.FailChunk(ctx, w.r.d.DB, s.ID, nil, w.r.now())
	if err != nil {
		return err
	}
	if n >= MaxFailures {
		w.r.log.WarnContext(ctx, "judge_incomplete", "project", s.Project, "repo", s.Repo, "scan", s.ID,
			"unjudged", unjudged, "attempt", n)
		return nil
	}
	return errModelFailed
}

// unjudged are the candidates of pending the run gave no verdict, in
// pending's order.
func unjudged(pending []scan.Candidate, run scan.JudgeRun) []scan.Candidate {
	judged := map[int]bool{}
	for _, j := range run.Judged {
		if j.Judged {
			judged[j.Candidate.ID] = true
		}
	}
	var out []scan.Candidate
	for _, c := range pending {
		if !judged[c.ID] {
			out = append(out, c)
		}
	}
	return out
}

// candidateFiles are the distinct files of the candidates, in order.
func candidateFiles(cands []scan.Candidate) []string {
	var out []string
	for _, c := range cands {
		if !slices.Contains(out, c.Finding.File) {
			out = append(out, c.Finding.File)
		}
	}
	return out
}

// rotateFirstFile moves the candidates of the first candidate's file behind
// the others, each group keeping its order.
func rotateFirstFile(cands []scan.Candidate) []scan.Candidate {
	if len(cands) == 0 {
		return cands
	}
	first := cands[0].Finding.File
	var front, back []scan.Candidate
	for _, c := range cands {
		if c.Finding.File == first {
			back = append(back, c)
		} else {
			front = append(front, c)
		}
	}
	return append(front, back...)
}

// gitFailure records a clone or read failure at the scan's cursor
// (FailChunk without a call). The MaxFailures-th in a row abandons the scan
// and the day goes on; before that the day stops, as the running scan holds
// the team's only slot, and the next start retries with a fresh fetch.
func (w *dayWork) gitFailure(ctx context.Context, s *store.Scan, repo gitrepo.Repo, what string, cause error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	n, err := store.FailChunk(ctx, w.r.d.DB, s.ID, nil, w.r.now())
	if err != nil {
		return err
	}
	w.r.log.WarnContext(ctx, "scan_git_failed", "project", s.Project, "repo", s.Repo, "scan", s.ID, "step", what,
		"attempt", n, logging.Err(cause))
	if n >= MaxFailures {
		return w.endScan(ctx, s, repo, store.ScanAbandoned, store.EndTooManyFailures)
	}
	return fmt.Errorf("%s %s/%s: %w", what, s.Project, s.Repo, cause)
}

// errForgeFailed ends the team's day as store.DayForgeFailed: the
// forge failed on the running scan's repo, and the scan holds the team's
// only slot, so no other repo can start.
var errForgeFailed = errors.New("forge failed on the running scan")

// forgeFailure records a forge error (other than 404) on the running
// scan's repo as a failure at its cursor, as gitFailure does, so an error
// that persists cannot hold the team's slot for good: the MaxFailures-th in
// a row abandons the scan and the day goes on with other repos; before that
// the day ends (errForgeFailed), not failed.
func (w *dayWork) forgeFailure(ctx context.Context, s *store.Scan, repo gitrepo.Repo, what string, cause error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	n, err := store.FailChunk(ctx, w.r.d.DB, s.ID, nil, w.r.now())
	if err != nil {
		return err
	}
	w.r.log.WarnContext(ctx, "scan_forge_failed", "project", s.Project, "repo", s.Repo, "scan", s.ID, "step", what,
		"attempt", n, logging.Err(cause))
	if n >= MaxFailures {
		return w.endScan(ctx, s, repo, store.ScanAbandoned, store.EndTooManyFailures)
	}
	return errForgeFailed
}

// endScan ends the running scan as it did not complete and deletes its
// clone.
func (w *dayWork) endScan(ctx context.Context, s *store.Scan, repo gitrepo.Repo, status, reason string) error {
	if err := store.EndScan(ctx, w.r.d.DB, s.ID, status, reason, w.r.now()); err != nil {
		return err
	}
	w.worked = true
	w.r.log.WarnContext(ctx, "scan_ended", "project", s.Project, "repo", s.Repo, "scan", s.ID,
		"scan_status", status, "reason", reason)
	w.removeClone(ctx, repo)
	return nil
}

// fetch brings branch into repo's clone under the clone's lock. Callers
// record it (recordFetch) once they know the scan it led to.
func (w *dayWork) fetch(ctx context.Context, repo gitrepo.Repo, cloneURL, branch string) (string, gitrepo.FetchStat, error) {
	defer w.r.locks.lock(repo.String())()
	return w.r.d.Git.Fetch(ctx, repo, cloneURL, w.fg.GitAuthHeader(), branch)
}

// recordFetch stores one fetch's row, err what the fetch returned, scanID nil
// when it led to no scan row. A branch not found leaves none: nothing was
// fetched. Nor does a fetch cut by a shutdown: the forge did not fail
// (forge.Transport counts requests the same way). A row that cannot be
// written is logged and fails nothing.
func (w *dayWork) recordFetch(ctx context.Context, repo gitrepo.Repo, scanID *int64, st gitrepo.FetchStat, err error) {
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	outcome := store.FetchFailed
	switch {
	case errors.Is(err, gitrepo.ErrBranchNotFound):
		return
	case errors.Is(err, gitrepo.ErrTooLarge):
		outcome = store.FetchTooLarge
	case err == nil:
		outcome = store.FetchOK
	}
	f := store.Fetch{TeamSlug: w.team.Slug, Project: repo.Project, Repo: repo.Slug, ScanID: scanID, Outcome: outcome,
		Duration: st.Duration}
	if st.SizeBytes > 0 {
		f.SizeBytes = &st.SizeBytes
	}
	if err := store.InsertFetch(context.WithoutCancel(ctx), w.r.d.DB, f, w.r.now()); err != nil {
		w.r.log.WarnContext(ctx, "fetch_record_failed", "project", repo.Project, "repo", repo.Slug, logging.Err(err))
	}
}

// cloneHead is the commit repo's clone holds, under its lock.
func (w *dayWork) cloneHead(ctx context.Context, repo gitrepo.Repo) (string, error) {
	defer w.r.locks.lock(repo.String())()
	return w.r.d.Git.Head(ctx, repo)
}

// removeClone deletes repo's clone under its lock; a failure is logged.
func (w *dayWork) removeClone(ctx context.Context, repo gitrepo.Repo) {
	unlock := w.r.locks.lock(repo.String())
	err := w.r.d.Git.Remove(repo)
	unlock()
	if err != nil {
		w.r.log.WarnContext(ctx, "clone_remove_failed", "project", repo.Project, "repo", repo.Slug, logging.Err(err))
	}
}

// open opens repo's clone at commit, orders its files and reads its team
// notes. Of the notes only the size is logged: they may hold anything.
func (w *dayWork) open(ctx context.Context, repo gitrepo.Repo, commit string) (*scanRun, error) {
	tree, err := w.r.d.Git.Open(ctx, repo, commit)
	if err != nil {
		return nil, err
	}
	plan, err := files.Order(ctx, tree)
	if err != nil {
		_ = tree.Close()
		return nil, err
	}
	notes, err := scan.ReadNotes(ctx, tree)
	if err != nil {
		_ = tree.Close()
		return nil, err
	}
	if !notes.None() {
		w.r.log.InfoContext(ctx, "team_notes", "project", repo.Project, "repo", repo.Slug, "commit", shortSHA(commit),
			"length", notes.Len(), "cut", notes.Cut())
	}
	return &scanRun{repo: repo, tree: tree, plan: plan, notes: notes}, nil
}
