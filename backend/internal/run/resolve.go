package run

import (
	"context"
	"errors"
	"slices"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// openNew is open for a scan about to start at commit, with what it reads
// (newList) and the repo's open findings that commit fixed (fixedAt), whether
// it reads their files or not. Checked before the scan's row exists:
// a tree that breaks here fails as one that breaks while its files are
// ordered, and the row then starts together with what it resolves.
func (w *dayWork) openNew(ctx context.Context, repo gitrepo.Repo, commit string) (*scanRun, []store.Finding, error) {
	open, err := store.OpenFindings(ctx, w.r.d.DB, w.team.Slug, repo.Project, repo.Slug)
	if err != nil {
		return nil, nil, err
	}
	known, err := store.KnownFiles(ctx, w.r.d.DB, w.team.Slug, repo.Project, repo.Slug)
	if err != nil {
		return nil, nil, err
	}
	last, err := store.LastScan(ctx, w.r.d.DB, w.team.Slug, repo.Project, repo.Slug)
	if err != nil {
		return nil, nil, err
	}
	sr, err := w.open(ctx, repo, commit)
	if err != nil {
		return nil, nil, err
	}
	fixed, err := fixedAt(ctx, chunk.SourceReader(sr.tree), open)
	if err != nil {
		sr.close()
		return nil, nil, err
	}
	from, quiet := readable(sr.plan, claimedFiles(open, fixed, known))
	sr.readable, sr.quiet = len(from), quiet
	sr.list, sr.forget = newList(sr.plan, from, sr.tree, known, w.r.cutoff(), readThrough(last))
	if len(sr.list) > 0 {
		if sr.known, err = w.knownProfile(ctx, repo); err != nil {
			sr.close()
			return nil, nil, err
		}
	}
	return sr, fixed, nil
}

// fixedAt are the findings the tree behind read no longer holds: the file is
// gone, or none of its lines is an evidence line of the finding. Each file is
// read once. A file that is there but cannot be shown (too large, binary, no
// regular file any more) proves nothing fixed: its findings stay open. Any
// other error fails the whole check.
func fixedAt(ctx context.Context, read chunk.Reader, open []store.Finding) ([]store.Finding, error) {
	var fixed []store.Finding
	// The files' line hashes; nil for a file that cannot be shown.
	files := map[string]map[string]bool{}
	for _, f := range open {
		lines, seen := files[f.File]
		if !seen {
			content, err := read(ctx, f.File)
			switch {
			case err == nil:
				lines = scan.LineHashes(content)
			case errors.Is(err, gitrepo.ErrNoEntry):
				lines = map[string]bool{}
			case errors.Is(err, gitrepo.ErrNotFile), errors.Is(err, gitrepo.ErrFileTooLarge), errors.Is(err, chunk.ErrBinary):
			default:
				return nil, err
			}
			files[f.File] = lines
		}
		if lines != nil && len(f.EvidenceHashes) > 0 &&
			!slices.ContainsFunc(f.EvidenceHashes, func(h string) bool { return lines[h] }) {
			fixed = append(fixed, f)
		}
	}
	return fixed, nil
}

// notFoundAgain are the repo's open findings the scan, completing with read
// files of its list behind the cursor, did not find again although it could
// have: it read the finding's file whole, the file changed since the finding
// was last seen, and nothing the scan stored repeats it (missed). A file not
// on the list was not read, so its findings stay as they are. The miss alone
// closes nothing: the judge decides (recheck). This is how a fix that leaves
// the quoted lines standing, a check put between them, gets its finding
// resolved. One whose flaw a mute silences (muted) is none of them: the mute
// settles it for good, so it is neither asked about nor resolved. readErr is a
// file that could not be read here.
func (w *dayWork) notFoundAgain(ctx context.Context, sr *scanRun, read int) (out []store.Finding, readErr, err error) {
	s, db := sr.scan, w.r.d.DB
	open, err := store.OpenFindings(ctx, db, s.TeamSlug, s.Project, s.Repo)
	if err != nil {
		return nil, nil, err
	}
	mutes, err := store.RepoMutes(ctx, db, s.TeamSlug, s.Project, s.Repo)
	if err != nil {
		return nil, nil, err
	}
	rows := map[string][]store.Finding{}
	whole := map[string]bool{}
	behind := map[string]bool{}
	for _, p := range sr.list[:read] {
		behind[p] = true
	}
	for _, f := range open {
		entry, held := sr.tree.Entry(f.File)
		if !held || !behind[f.File] {
			continue
		}
		if _, ok := rows[f.File]; !ok {
			if rows[f.File], err = store.FileFindings(ctx, db, s.TeamSlug, s.Project, s.Repo, f.File); err != nil {
				return nil, nil, err
			}
		}
		if !missed(f, rows[f.File], s.ID, entry.OID()) || muted(f, rows[f.File], mutes) {
			continue
		}
		if _, ok := whole[f.File]; !ok {
			if whole[f.File], err = w.shownWhole(ctx, sr, f.File); err != nil {
				return nil, err, nil
			}
		}
		if whole[f.File] {
			out = append(out, f)
		}
	}
	return out, nil, nil
}

// muted reports whether a mute silences the flaw the judged finding f stands
// for: it shares a line with f or a repeat of f, among rows, all findings
// stored for the file. The store's rule (flawMutes): a reply mutes the row its
// comment was posted for, which may be a repeat, and f then keeps its verdict.
func muted(f store.Finding, rows []store.Finding, mutes []store.Mute) bool {
	return slices.ContainsFunc(rows, func(r store.Finding) bool {
		return rowOfFlaw(r, f) && slices.ContainsFunc(mutes, func(m store.Mute) bool {
			return scan.Overlaps(r.File, r.EvidenceHashes, m.File, m.EvidenceHashes)
		})
	})
}

// rowOfFlaw reports whether r is the judged finding f or a repeat naming it.
func rowOfFlaw(r, f store.Finding) bool {
	return r.ID == f.ID || r.RepeatOf != nil && *r.RepeatOf == f.ID
}

// missed reports whether the scan did not see the open finding f in its file,
// whose blob id at the scan's commit is oid, though the file changed since a
// scan last did. rows are all findings stored for the file, oldest first. The
// scan saw it when a row of its own repeats f or shares a line with it, one
// dropped in validation included: the model still pointed there; a recheck that
// held f leaves such a row too. An unchanged file never counts as missed: one
// answer that differs must not even cost a judge call. Nor does one whose last
// sighting has no blob id (a row stored before file_oid): whether it changed is
// unknown until a scan repeats the finding.
func missed(f store.Finding, rows []store.Finding, scanID int64, oid string) bool {
	last := f
	for _, r := range rows {
		same := rowOfFlaw(r, f)
		overlaps := scan.Overlaps(f.File, f.EvidenceHashes, r.File, r.EvidenceHashes)
		if r.ScanID == scanID && (same || overlaps) {
			return false
		}
		// A repeat of several rows names one of them only; the others were seen
		// there all the same.
		if same || overlaps && r.FileOID != nil {
			last = r
		}
	}
	return last.FileOID != nil && *last.FileOID != oid
}

// shownWhole reports whether the chunks of the scan show all of the file: one
// they skip (chunk.Build) lies behind the cursor unread.
func (w *dayWork) shownWhole(ctx context.Context, sr *scanRun, path string) (bool, error) {
	content, err := chunk.SourceReader(sr.tree)(ctx, path)
	switch {
	case notShown(err):
		return false, nil
	case err != nil:
		return false, err
	}
	return chunk.Shown(path, content, w.r.d.Scan.ChunkTokens, chunk.RenderedCost(w.r.count)), nil
}

// notShown reports whether err is of a file that cannot be shown (gone, no
// regular file, too large, binary), not of a read that failed.
func notShown(err error) bool {
	return errors.Is(err, gitrepo.ErrNoEntry) || errors.Is(err, gitrepo.ErrNotFile) ||
		errors.Is(err, gitrepo.ErrFileTooLarge) || errors.Is(err, chunk.ErrBinary)
}

func idsOf(fs []store.Finding) []int64 {
	out := make([]int64, len(fs))
	for i, f := range fs {
		out[i] = f.ID
	}
	return out
}

// logResolved logs each finding the scan resolved, for reason
// (store.ResolvedGone, store.ResolvedJudgeCleared).
func (w *dayWork) logResolved(ctx context.Context, s *store.Scan, fixed []store.Finding, reason string) {
	for _, f := range fixed {
		w.r.log.InfoContext(ctx, "finding_resolved", "project", s.Project, "repo", s.Repo, "scan", s.ID,
			"finding", f.ID, "file", f.File, "verdict", f.Status, "reason", reason)
	}
}
