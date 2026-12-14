package scan

import (
	"fmt"
	"strings"

	"github.com/trick77/maloney/internal/chunk"
)

// ShownFile is a file or window a profile or judge prompt shows, with an
// optional note rendered after it ("cut: lines 1-40 of 300 shown"). The
// note is ours, never the file's: it is not in Content, so it gets no line
// number and is not indexed, and a proof quoting it matches nothing.
type ShownFile struct {
	chunk.File
	Note string
}

// RenderShown is chunk.Render with each note as a line of its own after its
// window, starting with "…" as the window separator does. Without notes it
// is chunk.Render's output byte for byte.
func RenderShown(shown []ShownFile) string {
	var order []string
	byPath := map[string][]ShownFile{}
	for _, f := range shown {
		if _, ok := byPath[f.Path]; !ok {
			order = append(order, f.Path)
		}
		byPath[f.Path] = append(byPath[f.Path], f)
	}
	blocks := make([]string, 0, len(order))
	for _, p := range order {
		var b strings.Builder
		for i, w := range byPath[p] {
			r := chunk.Render([]chunk.File{w.File})
			if i > 0 {
				b.WriteString("…\n")
				r = strings.TrimPrefix(r, "## File: "+p+"\n")
			}
			b.WriteString(r)
			if w.Note != "" {
				b.WriteString(noteLine(w.Note))
			}
		}
		blocks = append(blocks, b.String())
	}
	return strings.Join(blocks, "\n")
}

func noteLine(note string) string { return "… " + note + "\n" }

// chunkFiles is the files without their notes, as IndexFiles takes them.
func chunkFiles(shown []ShownFile) []chunk.File {
	out := make([]chunk.File, len(shown))
	for i, f := range shown {
		out[i] = f.File
	}
	return out
}

// cutNote says how much of a file a cut shows.
func cutNote(shown, total int) string {
	return fmt.Sprintf("cut: lines 1-%d of %d shown", shown, total)
}

// fitHead is a file's first lines as RenderShown shows them, within budget
// tokens under cost: the whole file when lines are all of it (total lines)
// and fit, else the most leading lines that fit with the cut note. ok false:
// not even one line fits. tokens is what the block costs.
func fitHead(path string, lines []string, total, budget int, cost chunk.Cost, count func(string) int) (ShownFile, int, bool) {
	if len(lines) == 0 || budget <= 0 {
		return ShownFile{}, 0, false
	}
	if len(lines) == total {
		content := strings.Join(lines, "")
		if t := cost.File(path, content); t <= budget {
			return ShownFile{File: chunk.File{Path: path, Content: content, StartLine: 1}}, t, true
		}
	}
	used := cost.Head(path) + count(noteLine(cutNote(total, total)))
	n := 0
	for n < len(lines) {
		t := cost.Line(n+1, lines[n])
		if used+t > budget {
			break
		}
		used += t
		n++
	}
	if n == 0 {
		return ShownFile{}, 0, false
	}
	return ShownFile{
		File: chunk.File{Path: path, Content: strings.Join(lines[:n], ""), StartLine: 1},
		Note: cutNote(n, total),
	}, used, true
}

// splitLines splits on "\n", each line keeping its newline; a final newline
// ends the last line and adds none. Empty content has no line.
func splitLines(content string) []string {
	if content == "" {
		return nil
	}
	lines := strings.SplitAfter(content, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// shownCost is what a shown file costs in the files block: a whole file
// as cost.File counts it, a window or cut as its heading, lines and note.
func shownCost(f ShownFile, cost chunk.Cost, count func(string) int) int {
	if f.Note == "" && f.StartLine <= 1 {
		return cost.File(f.Path, f.Content)
	}
	t := cost.Head(f.Path)
	for i, l := range splitLines(f.Content) {
		t += cost.Line(max(f.StartLine, 1)+i, l)
	}
	if f.Note != "" {
		t += count(noteLine(f.Note))
	}
	return t
}
