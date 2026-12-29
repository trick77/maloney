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

// openNew is open for a scan about to start at commit, with the repo's open
// findings that commit fixed (fixedAt). Checked before the scan's row exists:
// a tree that breaks here fails as one that breaks while its files are
// ordered, and the row then starts together with what it resolves.
func (w *dayWork) openNew(ctx context.Context, repo gitrepo.Repo, commit string) (*scanRun, []store.Finding, error) {
	open, err := store.OpenFindings(ctx, w.r.d.DB, w.team.Slug, repo.Project, repo.Slug)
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

func idsOf(fs []store.Finding) []int64 {
	out := make([]int64, len(fs))
	for i, f := range fs {
		out[i] = f.ID
	}
	return out
}

// logResolved logs each finding the scan resolved at its start.
func (w *dayWork) logResolved(ctx context.Context, s *store.Scan, fixed []store.Finding) {
	for _, f := range fixed {
		w.r.log.InfoContext(ctx, "finding_resolved", "project", s.Project, "repo", s.Repo, "scan", s.ID,
			"finding", f.ID, "file", f.File, "verdict", f.Status)
	}
}
