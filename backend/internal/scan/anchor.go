package scan

import (
	"encoding/json"
	"hash/fnv"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/trick77/maloney/internal/chunk"
)

// Index is what the prompt showed, per path: each shown line's hash under
// its real line number. Windows of one path merge into one entry. Hashes
// rather than text: a finding's evidence is checked against eight bytes a
// line.
type Index map[string]FileIndex

// FileIndex is one path's shown lines, by line number.
type FileIndex struct {
	Shown map[int]uint64
}

// IndexFiles indexes the files as chunk.Render shows them: every line under
// its real number (StartLine offset). Splits on "\n" like Render; a final
// newline ends the last line and adds none, a CR is ignored by the hash.
func IndexFiles(files []chunk.File) Index {
	idx := make(Index, len(files))
	for _, f := range files {
		fa, ok := idx[f.Path]
		if !ok {
			fa = FileIndex{Shown: map[int]uint64{}}
		}
		lines := strings.Split(f.Content, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		n := max(f.StartLine, 1)
		for _, line := range lines {
			fa.Shown[n] = hashLine(line)
			n++
		}
		idx[f.Path] = fa
	}
	return idx
}

// hashLine is the hash a shown line and a quoted evidence line are compared
// by. Whitespace runs collapse to one space and the ends are trimmed, so a
// quote that re-indents or re-spaces the code still matches it.
// strings.Fields splits on Unicode space, NBSP included.
func hashLine(text string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(normalize(text)))
	return h.Sum64()
}

// normalize is a line as the matcher and the identity compare it: trimmed,
// inner whitespace runs collapsed to one space; case kept.
func normalize(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// anchorSlack is how far `line` may sit from a quoted evidence line and
// still count as anchored on it. A finding about a block is anchored on its
// opening line about as often as on the line that breaks; both are honest.
const anchorSlack = 2

// reanchor is the line a finding cited at line ends up on, given the hashes
// of its evidence lines (at least one): line itself when it is shown and
// within anchorSlack of one, else the nearest such line within the slack,
// else the first evidence line when it is unique in the file. false: no
// single line to move it to.
func reanchor(line int, anchors []uint64, fa FileIndex) (int, bool) {
	n, near := nearestAnchor(line, anchors, fa.Shown)
	if near && isShown(fa, line) {
		return line, true
	}
	if near {
		return n, true
	}
	at := linesWithHash(anchors[0], fa.Shown)
	if len(at) != 1 {
		return 0, false
	}
	return at[0], true
}

func isShown(fa FileIndex, line int) bool {
	_, ok := fa.Shown[line]
	return ok
}

// nearestAnchor is the shown line within anchorSlack of line that carries an
// evidence hash, closest first, the lower line on a tie.
func nearestAnchor(line int, hashes []uint64, shown map[int]uint64) (int, bool) {
	for d := 0; d <= anchorSlack; d++ {
		for _, n := range []int{line - d, line + d} {
			if h, ok := shown[n]; ok && slices.Contains(hashes, h) {
				return n, true
			}
		}
	}
	return 0, false
}

func linesWithHash(h uint64, shown map[int]uint64) []int {
	var at []int
	for n, s := range shown {
		if s == h {
			at = append(at, n)
		}
	}
	return at
}

// gutterRE is the line-number gutter Render writes ("%5d  "), in case the
// model copied the whole rendered line. ASCII digits on purpose: the gutter
// is ours, never the file's text.
var gutterRE = regexp.MustCompile(`^\s*[0-9]+ [ +]`)

// isAnnotation reports whether a quoted line is a note or an elision rather
// than code: `//` or `#` followed by a space (or alone), a `/* … */` with
// nothing after it, or an ellipsis and nothing else. Only an evidence line
// that matches nothing is tested: a real comment in the file matches and
// counts as evidence.
//
// The shapes are narrow so code stays checked: bare `*`, `--`, `#` and `...`
// start a pointer write, a decrement, `#include`/`#[derive]` and a JS spread,
// and `/* nolint */ err = nil` carries code after its comment. Known limit,
// accepted: an invented comment line still passes, so a finding resting on a
// made-up comment plus one real line gets through.
func isAnnotation(quote string) bool {
	if inner, ok := unwrapQuoted(quote); ok {
		quote = inner
	}
	t := strings.TrimSpace(quote)
	switch {
	case t == "..." || t == "…":
		return true
	case t == "//" || strings.HasPrefix(t, "// "), t == "#" || strings.HasPrefix(t, "# "):
		return true
	case strings.HasPrefix(t, "/* ") || t == "/*":
		// Unclosed, or closed at the very end: no code after the comment.
		end := strings.Index(t, "*/")
		return end < 0 || end == len(t)-2
	}
	return false
}

// quotedLine is one evidence line as matchEvidence found it. form is the
// form that matched, empty when none did; split, that it came out of an entry
// of several lines.
type quotedLine struct {
	text  string
	form  string
	hash  uint64
	found bool
	split bool
}

// quotedLines matches every evidence line against fa, in order, leaving out
// blank lines and the model's own notes: an annotation (isAnnotation) that
// matches nothing, an elision between quoted lines or a note like "// close
// is missing here". It is not code, so it proves nothing either way.
//
// A line that is nothing but a copied gutter or diff marker (`+`, `-`,
// `   12  `) and matches nothing as written is left out the same way: it
// quotes no code.
//
// An entry with newlines in it is tried whole first: the model wraps a long
// line, or a note, over two. Only when it is neither does each of its lines
// have to match on its own: a statement of two lines sent as one entry.
func quotedLines(evidence []string, fa FileIndex) []quotedLine {
	var out []quotedLine
	for _, e := range evidence {
		if strings.TrimSpace(e) == "" {
			continue
		}
		form, h, found := matchEvidence(e, fa)
		if !found && (isAnnotation(e) || markerOnly(e)) {
			continue
		}
		if !found && strings.Contains(e, "\n") {
			for _, q := range quotedLines(strings.Split(e, "\n"), fa) {
				q.split = true
				out = append(out, q)
			}
			continue
		}
		out = append(out, quotedLine{text: e, form: form, hash: h, found: found})
	}
	return out
}

// matchEvidence finds a quoted line among the shown ones and returns the
// form of the quote that matched: the line as the file has it, modulo
// whitespace. The quote as given is tried first, then with a copied gutter
// or a leading diff marker taken off (code can itself start with `+`, `-`
// or a digit, so a stripped form is only a fallback), then with a comment
// marker put back on, and last unwrapped from a string literal. A form that
// is blank once normalised is never tried: its hash is every blank line's,
// so a lone `+` or a bare gutter would match any file with an empty line.
func matchEvidence(quote string, fa FileIndex) (string, uint64, bool) {
	candidates := evidenceForms(quote)
	// Last, the quote wrapped as a string literal, `"// Deliver …"`: two doc
	// comment lines quoted that way once matched nothing and took a correct
	// finding down. A line that is itself a string literal matched as
	// written above, so unwrapping only rescues one that did not. No comment
	// marker is put back on the unwrapped text: a quoted literal `"retry"`
	// would match the comment `# retry`.
	if inner, ok := unwrapQuoted(quote); ok {
		candidates = append(candidates, strippedForms(inner)...)
	}
	for _, c := range candidates {
		if normalize(c) == "" {
			continue
		}
		h := hashLine(c)
		if len(linesWithHash(h, fa.Shown)) > 0 {
			return c, h, true
		}
	}
	return "", 0, false
}

// evidenceForms is strippedForms, then the quote with a comment marker put
// back on: a doc comment line quoted minus its `//` once matched nothing and
// took a correct finding down. The index holds hashes, not text, so the
// marker is put back on and the result must be a whole shown line.
func evidenceForms(quote string) []string {
	candidates := strippedForms(quote)
	if t := strings.TrimSpace(quote); t != "" {
		for _, m := range commentMarkers {
			candidates = append(candidates, m+t)
		}
	}
	return candidates
}

// escapedIndentRE is an indentation whose tabs were escaped twice: a
// backslash and a `t` where the file has a tab.
var escapedIndentRE = regexp.MustCompile(`^\s*(?:\\t\s*)+`)

// strippedForms is a quote as written, then with an escaped indentation, a
// copied gutter or a diff marker taken off.
func strippedForms(quote string) []string {
	candidates := []string{quote}
	if loc := escapedIndentRE.FindStringIndex(quote); loc != nil {
		candidates = append(candidates, quote[loc[1]:])
	}
	if loc := gutterRE.FindStringIndex(quote); loc != nil {
		candidates = append(candidates, quote[loc[1]:])
	}
	if t := strings.TrimLeft(quote, " \t"); strings.HasPrefix(t, "+") || strings.HasPrefix(t, "-") {
		candidates = append(candidates, t[1:])
	}
	return candidates
}

// markerOnly reports a quote that strippedForms leaves blank: a copied gutter
// or diff marker with no code behind it.
func markerOnly(quote string) bool {
	return slices.ContainsFunc(strippedForms(quote)[1:], func(f string) bool { return normalize(f) == "" })
}

// unwrapQuoted takes a quote out of the double quotes the model wrapped it
// in, undoing the escapes inside (`\"`, `\t`) as JSON, else as Go, else
// keeping the inside as it is. Not wrapped, or empty inside: false.
func unwrapQuoted(quote string) (string, bool) {
	t := strings.TrimSpace(quote)
	if len(t) < 3 || t[0] != '"' || t[len(t)-1] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal([]byte(t), &s) != nil {
		var err error
		if s, err = strconv.Unquote(t); err != nil {
			s = t[1 : len(t)-1]
		}
	}
	return s, strings.TrimSpace(s) != ""
}

// commentMarkers are the line-comment openers a quote may have lost. Every
// one but `//` carries its space: `*cfg = x`, `#include` and `--count` are
// code, and without the space a quoted `cfg = x` would match the pointer
// write. The hash collapses the space run, so `//  text` matches too.
//
// Known limit, accepted: commented-out code quoted as live code passes
// (`// return nil` shown, `return nil` quoted), and so does the tail of a
// Markdown bullet or heading. The text is in the file either way; what is
// refused is a line that is nowhere.
var commentMarkers = []string{"// ", "//", "/// ", "# ", "* ", "-- "}

// shownPath resolves a git diff path (a/x, b/x) to the shown file x. An
// exact match wins, so a real top-level a/ or b/ directory keeps its name.
func shownPath(p string, idx Index) string {
	if _, ok := idx[p]; ok {
		return p
	}
	if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
		if _, ok := idx[p[2:]]; ok {
			return p[2:]
		}
	}
	return p
}
