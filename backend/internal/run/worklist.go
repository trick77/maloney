package run

import (
	"cmp"
	"context"
	"time"

	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/store"
)

// maxImporters is how many of the files importing a changed one a scan reads
// again with it: a controller nobody touched can turn vulnerable with the
// service it calls, but a change to a hub must not pull in the repository.
const maxImporters = 8

// newList is what a scan about to start reads of plan, in its order: the
// files not known as read (known: store.KnownFiles) at their current blob id
// since cutoff, those whose findings were not seen through
// (KnownFile.Unsettled), and the direct importers of the ones that changed.
// A file never read, or due again, pulls in no importers: nothing says it
// changed. forget are the rows to remove with the scan's start
// (store.NewScan.Forget).
func newList(plan *files.Plan, tree *gitrepo.Tree, known map[string]store.KnownFile, cutoff time.Time) (list, forget []string) {
	read := map[string]bool{}
	var changed []string
	for _, f := range plan.Files {
		k, ok := known[f.Path]
		e, held := tree.Entry(f.Path)
		switch {
		case !ok || !held:
			read[f.Path] = true
		case k.FileOID != e.OID():
			read[f.Path] = true
			changed = append(changed, f.Path)
		case !k.ScannedAt.After(cutoff) || k.Unsettled:
			read[f.Path] = true
		}
	}
	for _, p := range plan.Importers(changed, maxImporters) {
		read[p] = true
	}
	for _, f := range plan.Files {
		if read[f.Path] {
			list = append(list, f.Path)
		}
	}
	for p := range known {
		if _, scanned := plan.File(p); !scanned || read[p] {
			forget = append(forget, p)
		}
	}
	return list, forget
}

// resumeList is the list of the running scan scanID again: newList removed
// the rows of its files, so they are the ones without a row, still to read,
// and the ones it recorded itself. A file that comes due meanwhile is not
// among them, nor is one it skipped lost.
func resumeList(plan *files.Plan, known map[string]store.KnownFile, scanID int64) []string {
	var list []string
	for _, f := range plan.Files {
		if k, ok := known[f.Path]; !ok || k.ScanID == scanID {
			list = append(list, f.Path)
		}
	}
	return list
}

// cutoff is the time up to which a file or a repository profile was read too
// long ago (config.Scan.RescanAfterDays).
func (r *Runner) cutoff() time.Time {
	return r.now().AddDate(0, 0, -r.d.Scan.RescanAfterDays)
}

// newScan is the row of a scan of sr about to start at commit, fixed the
// findings it resolves with its start.
func (sr *scanRun) newScan(branch, commit string, fixed []store.Finding) store.NewScan {
	return store.NewScan{TeamSlug: sr.repo.Team, Project: sr.repo.Project, Repo: sr.repo.Slug, Branch: branch,
		CommitID: commit, OrderHash: files.HashPaths(sr.list), FilesTotal: len(sr.list),
		FilesUnchanged: len(sr.plan.Files) - len(sr.list), Forget: sr.forget, Profile: sr.known, Fixed: idsOf(fixed)}
}

// nothingNew reports whether a scan of the repo at head has nothing to read,
// which its last scan last tells without a clone: that one completed at head
// with no file left, and none is due again. A scan that found nothing to
// record is held to the time it finished.
func (r *Runner) nothingNew(ctx context.Context, last *store.Scan, head string) (bool, error) {
	if last.Status != store.ScanCompleted || last.CommitID != head ||
		last.EndReason != nil && *last.EndReason == store.EndChunkLimit {
		return false, nil
	}
	oldest, err := store.OldestRead(ctx, r.d.DB, last.TeamSlug, last.Project, last.Repo)
	if err != nil {
		return false, err
	}
	oldest = cmp.Or(oldest, last.FinishedAt)
	return oldest != nil && oldest.After(r.cutoff()), nil
}
