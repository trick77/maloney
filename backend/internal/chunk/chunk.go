// Package chunk cuts a scan's ordered files into chunks under a token budget,
// one per scan call, and renders a chunk's files the way the prompts show
// them.
package chunk

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
)

// Cursor is the first position not yet scanned: Index into the ordered paths
// (files.Plan.Paths), then Line inside that file (0 or 1 = from its first
// line). It maps 1:1 to scans.next_index/next_line.
type Cursor struct {
	Index int
	Line  int
}

// Skip reasons. Those shared with package files spell the same, so counts
// per reason add up across the plan and the chunks.
const (
	SkipBinary      = files.ReasonBinary
	SkipTooLarge    = files.ReasonTooLarge
	SkipLineTooLong = "line_too_long"
	SkipGone        = "gone"
)

// Skipped is a file the scan passed over, with why.
type Skipped struct {
	Path, Reason string
}

// Chunk is one scan call's share of a repo.
type Chunk struct {
	Files   []File // what the prompt shows, real line numbers via StartLine
	Next    Cursor // where the following chunk starts; zero when Done
	Done    bool   // nothing left after this chunk
	Scanned int    // files this chunk finished (a file split over chunks counts in the chunk holding its last line)
	// Finished are the files Scanned counts, by path: all of each was shown
	// by the end of this chunk, or it is empty.
	Finished []string
	Skipped  []Skipped
	Tokens   int
	// Cut: ctx ended before the chunk was full; Next is the first file not
	// read.
	Cut bool
}

// Overlap is how many lines a window of a split file repeats from the
// window before it, so code across the cut is seen whole once.
const Overlap = 40

// ErrBinary is a file files.Decode refuses: it holds a NUL byte.
var ErrBinary = errors.New("binary file")

// Reader returns a file's decoded text at the scanned commit.
type Reader func(ctx context.Context, path string) (string, error)

// SourceReader reads from src, refusing a file over files.MaxFileSize, and
// decodes it with files.Decode, as the plan did; a binary file is ErrBinary.
func SourceReader(src files.Source) Reader {
	return func(ctx context.Context, path string) (string, error) {
		b, err := src.Read(ctx, path, files.MaxFileSize)
		if err != nil {
			return "", err
		}
		text, ok := files.Decode(b)
		if !ok {
			return "", fmt.Errorf("read %q: %w", path, ErrBinary)
		}
		return text, nil
	}
}

// Cost is what a chunk's parts cost in tokens; Build sums it against the
// budget.
type Cost struct {
	// File is a whole file.
	File func(path, content string) int
	// Head is a window's heading.
	Head func(path string) int
	// Line is line n of a file, its newline included.
	Line func(n int, line string) int
}

// RawCost counts the content alone: no heading, no line numbers.
func RawCost(count func(string) int) Cost {
	return Cost{
		File: func(_, content string) int { return count(content) },
		Head: func(string) int { return 0 },
		Line: func(_ int, line string) int { return count(line) },
	}
}

// RenderedCost counts what the prompt shows (Render): each file's block with
// the blank line before it, its heading and every line behind its number
// gutter, which costs about as much as a short line's code.
func RenderedCost(count func(string) int) Cost {
	return Cost{
		File: func(path, content string) int {
			return count("\n" + Render([]File{{Path: path, Content: content, StartLine: 1}}))
		},
		Head: func(path string) int { return count(renderedHead(path)) },
		Line: func(n int, line string) int { return count(renderedLine(n, line)) },
	}
}

// renderedHead and renderedLine are Render's heading (with the blank line
// before a file's block) and line; a test pins them to it.
func renderedHead(path string) string { return "\n## File: " + path + "\n" }

func renderedLine(n int, line string) string {
	return fmt.Sprintf("%5d  %s\n", n, strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"))
}

// Build cuts the next chunk from the ordered paths, starting at cur. The
// order is the caller's (files.Plan.Paths) and is neither sorted nor assumed
// sorted. The same paths, contents, budget and cursor always give the same
// chunk, so resuming from Next after a restart reproduces exactly the chunks
// an uninterrupted run cuts.
//
// ctx ending (the read budget's deadline) after something was read cuts the
// chunk short (Cut): what was read is the chunk, Next the first file not
// read. The chunks after it may then differ from an uninterrupted run's;
// every scanned line is still shown once the walk ends, none skipped. With
// nothing read yet, ctx's error is returned.
//
// Whole files are added greedily while cost's sum stays within budget; a file
// that does not fit the rest of a non-empty chunk closes it. A file over the
// whole budget is cut on line boundaries into windows that repeat the
// previous window's last Overlap lines; a window chunk holds only that
// window, unless the window is the whole file. Window tokens are its heading
// plus the sum over its lines, each counted once per call. A file with a
// single line over budget is skipped whole.
//
// At most maxFiles files are read per call (skipped ones count; <= 0 = no
// cap). A read error is a skip when it is ErrBinary, gitrepo.ErrFileTooLarge,
// gitrepo.ErrNoEntry or gitrepo.ErrNotFile; any other, a broken source
// (gitrepo.ErrReaderBroken) included, is returned as is: the caller retries
// the same cursor later.
func Build(ctx context.Context, paths []string, cur Cursor, budget int, cost Cost, read Reader, maxFiles int) (Chunk, error) {
	if cur.Index < 0 {
		return Chunk{}, fmt.Errorf("cursor index %d: negative", cur.Index)
	}
	var ch Chunk
	i, line := cur.Index, max(cur.Line, 1)
	reads := 0
	// cut ends the chunk before file i when ctx ended: what was read stands.
	cut := func(err error) (Chunk, error) {
		if len(ch.Files) == 0 && len(ch.Skipped) == 0 && ch.Scanned == 0 {
			return Chunk{}, err
		}
		ch.Next, ch.Cut = Cursor{Index: i, Line: line}, true
		return ch, nil
	}
	skip := func(p, reason string) {
		ch.Skipped = append(ch.Skipped, Skipped{p, reason})
		i, line = i+1, 1
	}
	finish := func(p string) {
		ch.Scanned++
		ch.Finished = append(ch.Finished, p)
		i, line = i+1, 1
	}
	for i < len(paths) {
		p := paths[i]
		if maxFiles > 0 && reads >= maxFiles {
			ch.Next = Cursor{Index: i, Line: line}
			return ch, nil
		}
		if err := ctx.Err(); err != nil {
			return cut(err)
		}
		content, err := read(ctx, p)
		reads++
		if err != nil && ctx.Err() != nil {
			return cut(fmt.Errorf("read %s: %w", p, err))
		}
		if err != nil {
			switch {
			case errors.Is(err, ErrBinary):
				skip(p, SkipBinary)
			case errors.Is(err, gitrepo.ErrFileTooLarge):
				skip(p, SkipTooLarge)
			case errors.Is(err, gitrepo.ErrNoEntry), errors.Is(err, gitrepo.ErrNotFile):
				skip(p, SkipGone)
			default:
				return Chunk{}, fmt.Errorf("read %s: %w", p, err)
			}
			continue
		}
		if content == "" {
			finish(p)
			continue
		}
		if line == 1 {
			t := cost.File(p, content)
			if ch.Tokens+t <= budget {
				ch.Files = append(ch.Files, File{Path: p, Content: content, StartLine: 1})
				ch.Tokens += t
				finish(p)
				continue
			}
			if len(ch.Files) > 0 {
				ch.Next = Cursor{Index: i, Line: 1}
				return ch, nil
			}
		}

		// Window: the chunk holds no file yet.
		lines := splitLines(content)
		head := cost.Head(p)
		costs, fits := lineCosts(lines, head, budget, cost)
		if !fits {
			skip(p, SkipLineTooLong)
			continue
		}
		if line > len(lines) {
			// Past the end: nothing of this file is left.
			finish(p)
			continue
		}
		start, sum, last := line, head, line-1
		for last < len(lines) && sum+costs[last] <= budget {
			sum += costs[last]
			last++
		}
		// last is now the 1-based number of the window's final line.
		ch.Files = append(ch.Files, File{
			Path:      p,
			Content:   strings.Join(lines[start-1:last], ""),
			StartLine: start,
		})
		ch.Tokens += sum
		if last < len(lines) {
			next := last + 1 - Overlap
			if next <= start {
				next = last + 1
			}
			ch.Next = Cursor{Index: i, Line: next}
			return ch, nil
		}
		finish(p)
		if start > 1 {
			if i < len(paths) {
				ch.Next = Cursor{Index: i, Line: 1}
				return ch, nil
			}
			break
		}
		// The window was the whole file: a normal file, keep filling.
	}
	ch.Done = true
	ch.Next = Cursor{}
	return ch, nil
}

// lineCosts are the lines' costs in a window under a heading of cost head;
// false when one alone is over the budget.
func lineCosts(lines []string, head, budget int, cost Cost) ([]int, bool) {
	costs := make([]int, len(lines))
	for k, l := range lines {
		costs[k] = cost.Line(k+1, l)
		if head+costs[k] > budget {
			return nil, false
		}
	}
	return costs, true
}

// Shown reports whether Build, under the same budget and cost, shows every
// line of the file, whole or window by window, rather than skip it for one
// line over the budget (SkipLineTooLong).
func Shown(path, content string, budget int, cost Cost) bool {
	if content == "" || cost.File(path, content) <= budget {
		return true
	}
	_, fits := lineCosts(splitLines(content), cost.Head(path), budget, cost)
	return fits
}

// splitLines splits on "\n", each line keeping its newline; a final newline
// ends the last line and adds none.
func splitLines(content string) []string {
	lines := strings.SplitAfter(content, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
