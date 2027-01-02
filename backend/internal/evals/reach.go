package evals

import (
	"context"
	"slices"
	"strings"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
)

// Reach is how a first scan of a whole repository comes to an expected entry:
// what the files' order decides before a model is asked.
type Reach struct {
	// Place is the 1-based place of the entry's file in the scan's list, 0 for a
	// file the scan does not read. Listed is the list's length.
	Place, Listed int
	// Chunk is the first chunk showing the entry's first line, 1-based, 0 when
	// the scan ends before it.
	Chunk int
	// Apart are the entry's related files that no chunk shows together with that
	// line, of Related.
	Apart   []string
	Related int
}

// Together reports whether one chunk shows the line, and each related file
// shares one with it.
func (r Reach) Together() bool { return r.Chunk > 0 && len(r.Apart) == 0 }

// ReachOf orders src, the repository an entry is from, and cuts it into chunks
// of chunkTokens as production does, at most maxChunks. It asks no model.
func ReachOf(ctx context.Context, src files.Source, e Expectation, count func(string) int, chunkTokens, maxChunks int) (Reach, error) {
	plan, err := files.Order(ctx, src)
	if err != nil {
		return Reach{}, err
	}
	paths := plan.Paths()
	r := Reach{Place: slices.Index(paths, e.File) + 1, Listed: len(paths), Related: len(e.Related)}
	beside := map[string]bool{}
	cost, read := chunk.RenderedCost(count), chunk.SourceReader(src)
	// As in a run, a file cut open is read to its end, whatever the limit.
	var cur chunk.Cursor
	for n := 1; cur.Index < len(paths) && (n <= maxChunks || cur.Line > 1); n++ {
		ch, err := chunk.Build(ctx, paths, cur, chunkTokens, cost, read, 0)
		if err != nil {
			return Reach{}, err
		}
		// Build gives the chunk it had begun when ctx ended, and no error.
		if err := ctx.Err(); err != nil {
			return Reach{}, err
		}
		if slices.ContainsFunc(ch.Files, func(f chunk.File) bool { return f.Path == e.File && shows(f, e.Lines[0]) }) {
			if r.Chunk == 0 {
				r.Chunk = n
			}
			for _, f := range ch.Files {
				beside[f.Path] = true
			}
		}
		if ch.Done {
			break
		}
		cur = ch.Next
	}
	for _, p := range e.Related {
		if !beside[p] {
			r.Apart = append(r.Apart, p)
		}
	}
	return r, nil
}

// shows reports whether line is in f's window.
func shows(f chunk.File, line int) bool {
	end := f.StartLine + strings.Count(strings.TrimSuffix(f.Content, "\n"), "\n")
	return f.StartLine <= line && line <= end
}
