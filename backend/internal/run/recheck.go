package run

import (
	"context"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// recheck puts the open findings the completing scan missed (notFoundAgain)
// to the judge again, as they stand in their files now (scan.Standing): a
// held one stays open with the verdict it had and a sighting of this scan, a
// dropped one is resolved (store.CommitRecheck). One the judge gives no
// verdict, or that cannot be shown to it, stays open.
//
// missed are the judged rows, never an earlier sighting, whose evidence is
// cut already. It is the end of a scan, so neither the day's calls nor its
// money hold it back, and a failure ends the day as judgeAll's does
// (judgeRuns).
func (w *dayWork) recheck(ctx context.Context, sr *scanRun, missed []store.Finding) (ended bool, err error) {
	r, s := w.r, sr.scan
	var (
		cands []scan.Candidate
		// rowOf is the finding behind each candidate id.
		rowOf = map[int]store.Finding{}
		site  = store.FindingSite{ScanID: s.ID, TeamSlug: s.TeamSlug, Project: s.Project, Repo: s.Repo, Day: w.day,
			FileOIDs: map[string]string{}}
		read = chunk.SourceReader(sr.tree)
		// contents are the files read; nil for one that cannot be shown.
		contents = map[string]*string{}
	)
	for _, f := range missed {
		content, seen := contents[f.File]
		if !seen {
			text, err := read(ctx, f.File)
			switch {
			case err == nil:
				content = &text
			case notShown(err):
			default:
				sr.close()
				if err := w.gitFailure(ctx, s, sr.repo, "recheck_read", err); err != nil {
					return false, err
				}
				return true, nil
			}
			contents[f.File] = content
		}
		if content == nil {
			continue
		}
		standing, ok := scan.Standing(store.ScanFindingOf(f), *content)
		if !ok {
			continue
		}
		id := len(cands) + 1
		cands = append(cands, scan.Candidate{ID: id, Finding: standing})
		rowOf[id] = f
		if e, ok := sr.tree.Entry(f.File); ok {
			site.FileOIDs[f.File] = e.OID()
		}
	}
	return w.judgeRuns(ctx, sr, cands, true, "recheck_left_unfit", func(run scan.JudgeRun) error {
		w.worked = true
		var checks []store.Recheck
		for _, j := range run.Judged {
			if j.Judged {
				checks = append(checks, store.Recheck{FindingID: rowOf[j.Candidate.ID].ID,
					Held: j.Verdict != scan.VerdictDropped, Seen: j.Candidate.Finding})
			}
		}
		if err := store.CommitRecheck(context.WithoutCancel(ctx), r.d.DB, site, run, checks, r.now()); err != nil {
			return err
		}
		var cleared []store.Finding
		for _, j := range run.Judged {
			if !j.Judged {
				continue
			}
			f, held := rowOf[j.Candidate.ID], j.Verdict != scan.VerdictDropped
			r.log.InfoContext(ctx, "finding_rechecked", "project", s.Project, "repo", s.Repo, "scan", s.ID,
				"finding", f.ID, "file", f.File, "held", held, "judge_reason", j.Reason)
			if !held {
				cleared = append(cleared, f)
			}
		}
		w.logResolved(ctx, s, cleared, store.ResolvedJudgeCleared)
		return nil
	})
}
