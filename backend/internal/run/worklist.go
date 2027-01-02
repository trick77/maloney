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

// maxImports is how many of the files a changed or new one imports a scan
// reads again with it, so that the controller and the query it now reaches are
// shown together: as many as the plan places behind an entry point, the ones a
// scan of the whole repository would show beside it.
const maxImports = files.MaxImportsPerEntry

// readable are the files of plan a scan may read, in its order: all but the
// quiet ones (files.File.Quiet), of which those in claimed are read too. quiet
// are these.
func readable(plan *files.Plan, claimed map[string]bool) (from []files.File, quiet []string) {
	for _, f := range plan.Files {
		if f.Quiet && !claimed[f.Path] {
			continue
		}
		from = append(from, f)
		if f.Quiet {
			quiet = append(quiet, f.Path)
		}
	}
	return from, quiet
}

// claimedFiles are the files a finding still asks to read, whatever their
// patterns say: those of the findings, the ones in without left out, as nothing
// else would ever tell that the flaw is gone; and those whose finding no judge
// has seen (KnownFile.Unsettled).
func claimedFiles(findings, without []store.Finding, known map[string]store.KnownFile) map[string]bool {
	gone := map[int64]bool{}
	for _, f := range without {
		gone[f.ID] = true
	}
	out := map[string]bool{}
	for _, f := range findings {
		if !gone[f.ID] {
			out[f.File] = true
		}
	}
	for p, k := range known {
		if k.Unsettled {
			out[p] = true
		}
	}
	return out
}

// newList is what a scan about to start reads of plan, in its order: of the
// readable ones (from) the files not known as read (known: store.KnownFiles) at
// their current blob id since cutoff, those whose findings were not seen through
// (KnownFile.Unsettled), the direct importers of the ones that changed, and
// what the changed and the new ones import directly. Neither goes a step
// further: no importer or import brings files of its own.
//
// A file without a row is new only when the repo's last scan read its list to
// the end (through, readThrough); else it is most likely one that scan never
// got to, and brings nothing. Its imports, read before, would stand in front
// of it in every scan and could use up the chunk limit each time. A file never
// read brings no importers either, nor does one due again bring anything:
// nothing says it changed. forget are the rows to remove with the scan's start
// (store.NewScan.Forget), those of files no longer readable among them: never
// read again, they would count as due for good.
func newList(plan *files.Plan, from []files.File, tree *gitrepo.Tree, known map[string]store.KnownFile, cutoff time.Time, through bool) (list, forget []string) {
	read := map[string]bool{}
	var changed, added []string
	may := map[string]bool{}
	for _, f := range from {
		may[f.Path] = true
		k, ok := known[f.Path]
		e, held := tree.Entry(f.Path)
		switch {
		case !ok || !held:
			read[f.Path] = true
			if through {
				added = append(added, f.Path)
			}
		case k.FileOID != e.OID():
			read[f.Path] = true
			changed = append(changed, f.Path)
		case !k.ScannedAt.After(cutoff) || k.Unsettled:
			read[f.Path] = true
		}
	}
	for _, p := range plan.Importers(changed, maxImporters, may) {
		read[p] = true
	}
	for _, p := range plan.ImportsOf(append(added, changed...), maxImports, may) {
		read[p] = true
	}
	for _, f := range from {
		if read[f.Path] {
			list = append(list, f.Path)
		}
	}
	for p := range known {
		if !may[p] || read[p] {
			forget = append(forget, p)
		}
	}
	return list, forget
}

// resumeList is the list of the running scan scanID again: newList removed
// the rows of its files, so they are the ones without a row, still to read,
// and the ones it recorded itself. A file that comes due meanwhile is not
// among them, nor is one it skipped lost.
func resumeList(from []files.File, known map[string]store.KnownFile, scanID int64) []string {
	var list []string
	for _, f := range from {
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
		FilesUnchanged: sr.readable - len(sr.list), FilesClientUnread: len(sr.plan.Files) - sr.readable, QuietFiles: sr.quiet, Forget: sr.forget, Profile: sr.known,
		TeamNotes: !sr.notes.None(), Fixed: idsOf(fixed)}
}

// readThrough reports whether the repo's last scan, nil for none, got to the
// end of its list.
func readThrough(last *store.Scan) bool {
	return last != nil && last.Status == store.ScanCompleted &&
		(last.EndReason == nil || *last.EndReason != store.EndChunkLimit)
}

// nothingNew reports whether a scan of the repo at head has nothing to read,
// which its last scan last tells without a clone: that one completed at head
// with no file left, and none is due again. A scan that found nothing to
// record is held to the time it finished.
func (r *Runner) nothingNew(ctx context.Context, last *store.Scan, head string) (bool, error) {
	if !readThrough(last) || last.CommitID != head {
		return false, nil
	}
	oldest, err := store.OldestRead(ctx, r.d.DB, last.TeamSlug, last.Project, last.Repo)
	if err != nil {
		return false, err
	}
	oldest = cmp.Or(oldest, last.FinishedAt)
	return oldest != nil && oldest.After(r.cutoff()), nil
}
