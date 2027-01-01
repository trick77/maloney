package run

import (
	"context"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// fixShare is the share of the chunk budget a fix call shows of the finding's
// file: a tenth, so the store.MaxFixCalls of a scan take about two scan chunks
// from the day's spend, which the repos after it share.
const fixShare = 10

// Why no fix was asked for one finding, beside the store's reasons, which hold
// for all that are left.
const (
	// fixUnreadable: its file could not be read.
	fixUnreadable = "unreadable"
	// fixTooLarge: not even its own lines fit the call (scan.ProposeFix).
	fixTooLarge = "too_large"
)

// proposeFixes asks the model for a patch proposal for each critical finding
// of the scan that has none yet, one call each, and stores what came of it. A
// proposal is an extra to the report: a failed call or an unreadable file
// leaves its finding without one, is no failure at the cursor, is not retried
// and ends neither the scan nor the day. Only ctx ending and the store return
// an error.
//
// At most store.MaxFixCalls a scan, counted in the ledger, so a restart does
// not start over. The day's call cap does not hold them back: it paces
// scanning, counts profile and scan calls only, and is often what the scan
// just used up, which would leave its findings without a proposal for good.
// The day's spend limit does: it bounds money, whatever that buys, and a scan
// without proposals is still a whole one.
func (w *dayWork) proposeFixes(ctx context.Context, sr *scanRun) error {
	r, s := w.r, sr.scan
	db := r.d.DB
	cands, err := store.FixCandidates(ctx, db, s.ID)
	if err != nil || len(cands) == 0 {
		return err
	}
	done, err := store.FixCalls(ctx, db, s.ID)
	if err != nil {
		return err
	}
	read := chunk.SourceReader(sr.tree)
	for i, f := range cands {
		if ctx.Err() != nil {
			// The rest keeps no status: the resumed scan asks for it.
			return ctx.Err()
		}
		if done >= store.MaxFixCalls {
			return w.skipFixes(ctx, s, cands[i:], store.FixReasonLimit)
		}
		if over, err := w.overDayCost(ctx); err != nil {
			return err
		} else if over {
			return w.skipFixes(ctx, s, cands[i:], store.FixReasonDayCost)
		}
		content, err := read(ctx, f.File)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			r.log.WarnContext(ctx, "fix_read_failed", "project", s.Project, "repo", s.Repo, "scan", s.ID,
				"finding", f.ID, logging.Err(err))
			if err := w.skipFixes(ctx, s, cands[i:i+1], fixUnreadable); err != nil {
				return err
			}
			continue
		}
		res := scan.ProposeFix(ctx, w.asker, scan.FixRequest{Finding: store.ScanFindingOf(f), Proof: f.Proof,
			Profile: storedProfile(s), Ecosystems: sr.plan.Ecosystems([]string{f.File}), Content: content,
			Budget: r.d.Scan.ChunkTokens / fixShare, Count: r.count})
		if !res.Asked {
			if err := w.skipFixes(ctx, s, cands[i:i+1], fixTooLarge); err != nil {
				return err
			}
			continue
		}
		call := store.FixCall(w.callSite(s), res.Outcome, res.Cost)
		if ctx.Err() != nil {
			// Shutdown: the call goes in the ledger, the finding keeps no status.
			_, _ = store.InsertCall(context.WithoutCancel(ctx), db, call)
			return ctx.Err()
		}
		fix := store.FindingFix{Status: res.Fix.Status, Reason: res.Fix.Reason, Line: res.Fix.Line,
			EndLine: res.Fix.EndLine, Replacement: res.Fix.Replacement, Hint: res.Fix.Hint}
		if err := store.CommitFix(context.WithoutCancel(ctx), db, call, f.ID, fix); err != nil {
			w.keepCalls(ctx, s.ID, call)
			return err
		}
		done++
		w.worked = true
		// Never the hint or the replacement: model text, written from code.
		r.log.InfoContext(ctx, "fix_proposed", "project", s.Project, "repo", s.Repo, "scan", s.ID, "finding", f.ID,
			"status", fix.Status, "reason", fix.Reason, "outcome", res.Outcome.String())
	}
	return nil
}

// overDayCost reports whether the day's spend reached its limit. spent names
// the call cap first when both hold; that one does not stop a fix call, so the
// spend is then asked for on its own.
func (w *dayWork) overDayCost(ctx context.Context) (bool, error) {
	limit, err := w.spent(ctx)
	if err != nil || limit != store.DayBudgetSpent {
		return limit == store.DayCostLimit, err
	}
	spend, err := store.DaySpent(ctx, w.r.d.DB, w.team.Slug, w.day)
	return err == nil && spend.NanoUSD >= w.r.d.Scan.MaxNanoUSDPerDay, err
}

// skipFixes stores that no fix is asked for the findings, and why.
func (w *dayWork) skipFixes(ctx context.Context, s *store.Scan, fs []store.Finding, reason string) error {
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	if err := store.SkipFix(ctx, w.r.d.DB, ids, reason); err != nil {
		return err
	}
	w.r.log.InfoContext(ctx, "fix_skipped", "project", s.Project, "repo", s.Repo, "scan", s.ID, "findings", len(ids),
		"reason", reason)
	return nil
}
