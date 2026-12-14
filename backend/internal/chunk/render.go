package chunk

import (
	"fmt"
	"strings"
)

// File is one file shown in full, or a window of it: Content holds the lines
// from StartLine on (0 or 1 = from line 1), so a window of lines 400-900 keeps
// its real line numbers.
type File struct {
	Path      string
	Content   string
	StartLine int
}

// Render renders the block the scan and judge prompts show: "## File: <path>\n"
// then each line as "%5d  %s\n" with its real line number (StartLine offset);
// two windows of one path are separated by a "…" line, under one heading.
// Paths keep their first appearance's order, windows theirs. A file's blocks
// are separated by a blank line. Lines split on "\n": a final newline adds no
// line, a trailing CR is dropped.
func Render(files []File) string {
	var order []string
	byPath := map[string][]File{}
	for _, f := range files {
		if _, ok := byPath[f.Path]; !ok {
			order = append(order, f.Path)
		}
		byPath[f.Path] = append(byPath[f.Path], f)
	}
	var b strings.Builder
	for i, path := range order {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "## File: %s\n", path)
		for j, w := range byPath[path] {
			if j > 0 {
				b.WriteString("…\n")
			}
			lines := strings.Split(w.Content, "\n")
			if lines[len(lines)-1] == "" {
				lines = lines[:len(lines)-1]
			}
			n := max(w.StartLine, 1)
			for _, line := range lines {
				fmt.Fprintf(&b, "%5d  %s\n", n, strings.TrimSuffix(line, "\r"))
				n++
			}
		}
	}
	return b.String()
}
