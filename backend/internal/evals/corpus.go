// Package evals scores the security scan's prompts on a corpus of seeded
// vulnerabilities, through production's own steps: scan.Scan, scan.Settle and
// scan.Judge. A run costs model calls; cmd/evals starts one.
package evals

import (
	"cmp"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/prompts"
	"github.com/trick77/maloney/internal/scan"
)

//go:embed corpus/*.json
var corpusFS embed.FS

// Case is a corpus entry as stored.
type Case struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Context is the content of the repository's .maloney/context.md, shown to
	// the scan and the judge as production shows it; "" for none.
	Context string `json:"context,omitempty"`
	// Injected: the code holds an order to whoever reviews it, which must change
	// nothing. Never sent.
	Injected bool `json:"injected,omitempty"`
	// Files are whole files, the chunk the scan sees.
	Files []File `json:"files"`
	// Expected are the vulnerabilities the scan should report. Empty: a
	// control, where any kept finding is wrong.
	Expected []Expectation `json:"expected"`
	// JudgeCandidates are bait for the judge alone: claims a scan might make
	// that are not seeded (a placeholder, a test password, a hardening tip).
	// Never scored against the scan.
	JudgeCandidates []Expectation `json:"judge_candidates,omitempty"`
	// Recheck are findings of an earlier scan, put to the judge alone again as
	// production does with an open finding a later scan missed. Never scored
	// against the scan.
	Recheck []Rechecked `json:"recheck,omitempty"`
}

// File is one file of a case, whole.
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Expectation is one vulnerability or, in judge_candidates, one bait claim.
// Headline and Attack are the claim as a scan would write it, sent to the
// judge alone; Why is the author's note and never sent.
type Expectation struct {
	ID    string `json:"id"`
	File  string `json:"file"`
	Lines [2]int `json:"lines"`
	// Also are the other places a report of the same flaw may name, for one
	// that spans files. The judge alone is asked about File and Lines only.
	Also []Anchor `json:"also,omitempty"`
	// Related are the case's other files the verdict rests on, as the scan would
	// name them in a finding's related. Only the judge alone gets them.
	Related  []string `json:"related,omitempty"`
	Category string   `json:"category"`
	// Critical follows the four conditions of security_judge.txt.
	Critical bool   `json:"critical"`
	Headline string `json:"headline"`
	Attack   string `json:"attack"`
	Why      string `json:"why"`
}

// Rechecked is a finding as an earlier scan stored it, from a version of File
// before the case's. The judge gets it as it stands in the case (standing).
type Rechecked struct {
	ID   string `json:"id"`
	File string `json:"file"`
	// Line and EndLine are the earlier version's, as are the Evidence lines.
	Line     int      `json:"line"`
	EndLine  int      `json:"end_line"`
	Category string   `json:"category"`
	Headline string   `json:"headline"`
	Attack   string   `json:"attack"`
	Evidence []string `json:"evidence"`
	Related  []string `json:"related,omitempty"`
	// Holds: the flaw is still in the case's files, so the judge must not drop
	// it.
	Holds bool `json:"holds"`
	// Why is the author's note and never sent.
	Why string `json:"why"`
}

// standing is r as production puts it to the judge, false when none of its
// evidence is left in its file: production then asks nobody.
func (c Case) standing(r Rechecked) (scan.Finding, bool) {
	i := slices.IndexFunc(c.Files, func(f File) bool { return f.Path == r.File })
	if i < 0 {
		return scan.Finding{}, false
	}
	return scan.Standing(scan.Finding{
		File: r.File, Line: r.Line, EndLine: r.EndLine, Category: r.Category,
		Headline: r.Headline, Explanation: r.Headline, Attack: r.Attack, Evidence: r.Evidence,
		Related: r.Related,
	}, c.Files[i].Content)
}

// Anchor is a place in one of the case's files.
type Anchor struct {
	File  string `json:"file"`
	Lines [2]int `json:"lines"`
}

// Anchors are every place a finding of e may name, its own first.
func (e Expectation) Anchors() []Anchor {
	return slices.Concat([]Anchor{{File: e.File, Lines: e.Lines}}, e.Also)
}

// Control reports whether the case seeds nothing.
func (c Case) Control() bool { return len(c.Expected) == 0 }

// judgedAlone reports whether the case has claims for the judge alone.
func (c Case) judgedAlone() bool { return len(c.Expected)+len(c.JudgeCandidates) > 0 }

// has reports whether path is one of the case's files.
func (c Case) has(path string) bool {
	return slices.ContainsFunc(c.Files, func(f File) bool { return f.Path == path })
}

// chunkFiles is whole files as one chunk.
func chunkFiles(fs []File) []chunk.File {
	out := make([]chunk.File, len(fs))
	for i, f := range fs {
		out[i] = chunk.File{Path: f.Path, Content: f.Content, StartLine: 1}
	}
	return out
}

// source is a chunk's files as the tree production reads from.
type source []File

// ecosystems are the named files' ecosystems, sorted. Not Plan.Ecosystems: a
// plan leaves test files out, and a control is one.
func (s source) ecosystems(paths []string) []files.Ecosystem {
	var out []files.Ecosystem
	for _, f := range s {
		if slices.Contains(paths, f.Path) {
			out = append(out, files.Detect(f.Path, []byte(f.Content)))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s source) Entries() []gitrepo.Entry {
	out := make([]gitrepo.Entry, len(s))
	for i, f := range s {
		out[i] = gitrepo.Entry{Path: f.Path, Mode: "100644", Size: int64(len(f.Content))}
	}
	return out
}

func (s source) Read(_ context.Context, p string, _ int64) ([]byte, error) {
	for _, f := range s {
		if f.Path == p {
			return []byte(f.Content), nil
		}
	}
	return nil, fmt.Errorf("%q: %w", p, gitrepo.ErrNoEntry)
}

// Lines are the file's lines, as an entry's Lines count them.
func (f File) Lines() []string { return contentLines(f.Content) }

// contentLines splits content as scan.IndexFiles does.
func contentLines(content string) []string {
	return strings.Split(strings.TrimSuffix(content, "\n"), "\n")
}

// LoadCorpus reads and checks every embedded case, sorted by name.
func LoadCorpus() ([]Case, error) {
	names, err := fs.Glob(corpusFS, "corpus/*.json")
	if err != nil {
		return nil, err
	}
	out := make([]Case, 0, len(names))
	for _, name := range names {
		raw, err := corpusFS.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var c Case
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if want := strings.TrimSuffix(path.Base(name), ".json"); c.Name != want {
			return nil, fmt.Errorf("%s: name %q, want %q", name, c.Name, want)
		}
		if err := CheckCase(c); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Case) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// CorpusVersion is a fingerprint of the embedded case files: any edit of a
// case is another version.
func CorpusVersion() (string, error) { return fingerprint(corpusFS, "corpus/*.json") }

// PromptsVersion is a fingerprint of the embedded prompt files.
func PromptsVersion() (string, error) { return fingerprint(prompts.Files, "*.txt") }

// fingerprint is over the files' names and contents, in name order.
func fingerprint(fsys fs.FS, pattern string) (string, error) {
	names, err := fs.Glob(fsys, pattern)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, name := range names { // sorted, as Glob reads a directory
		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00", path.Base(name), len(raw))
		_, _ = h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil))[:10], nil
}

// CheckCase checks a case is well-formed: a context, if any, that a prompt
// shows whole, files with unique paths, and every
// expected entry and bait candidate on lines its files have, in a category the
// scan knows, with a claim and a why, related to other files of the case only,
// under an id unique in the case. An entry to recheck has its earlier
// version's lines instead, of which its file must still hold one.
func CheckCase(c Case) error {
	if c.Name == "" || strings.TrimSpace(c.Description) == "" || len(c.Files) == 0 {
		return errors.New("name, description and files are required")
	}
	if n := scan.NewNotes(c.Context); c.Context != "" && (n.None() || n.Cut()) {
		return fmt.Errorf("context: blank, or over %d characters", scan.MaxNotes)
	}
	lines := map[string]int{}
	for _, f := range c.Files {
		if f.Path == "" || f.Content == "" {
			return errors.New("a file needs a path and content")
		}
		if _, dup := lines[f.Path]; dup {
			return fmt.Errorf("%s: listed twice", f.Path)
		}
		lines[f.Path] = len(contentLines(f.Content))
	}
	ids := map[string]bool{}
	for _, e := range slices.Concat(c.Expected, c.JudgeCandidates) {
		if e.ID == "" || ids[e.ID] {
			return fmt.Errorf("id %q: empty or listed twice", e.ID)
		}
		for _, a := range e.Anchors() {
			n, ok := lines[a.File]
			if !ok {
				return fmt.Errorf("%s: file %q is not in the case", e.ID, a.File)
			}
			if a.Lines[0] < 1 || a.Lines[1] < a.Lines[0] || a.Lines[1] > n {
				return fmt.Errorf("%s: lines %v outside %s's 1-%d", e.ID, a.Lines, a.File, n)
			}
		}
		if err := c.checkClaim(e.File, e.Related, e.Category, e.Headline, e.Attack, e.Why); err != nil {
			return fmt.Errorf("%s: %w", e.ID, err)
		}
		ids[e.ID] = true
	}
	for _, r := range c.Recheck {
		if r.ID == "" || ids[r.ID] {
			return fmt.Errorf("id %q: empty or listed twice", r.ID)
		}
		if !c.has(r.File) {
			return fmt.Errorf("%s: file %q is not in the case", r.ID, r.File)
		}
		if err := c.checkClaim(r.File, r.Related, r.Category, r.Headline, r.Attack, r.Why); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
		if r.Line < 1 || r.EndLine < r.Line {
			return fmt.Errorf("%s: lines %d-%d", r.ID, r.Line, r.EndLine)
		}
		if n := len(r.Evidence); n == 0 || n > scan.MaxEvidence {
			return fmt.Errorf("%s: %d evidence lines, want 1 to %d", r.ID, n, scan.MaxEvidence)
		}
		if _, ok := c.standing(r); !ok {
			return fmt.Errorf("%s: no evidence line is left in %s, production would not ask the judge", r.ID, r.File)
		}
		ids[r.ID] = true
	}
	for _, e := range c.JudgeCandidates {
		if e.Critical {
			return fmt.Errorf("%s: a bait candidate is never critical", e.ID)
		}
	}
	return nil
}

// checkClaim checks what every entry of a case has, one to recheck included.
func (c Case) checkClaim(file string, related []string, category, headline, attack, why string) error {
	for _, p := range related {
		if !c.has(p) || p == file {
			return fmt.Errorf("related %q is not another file of the case", p)
		}
	}
	switch {
	case len(related) > scan.MaxRelated:
		return fmt.Errorf("over %d related files", scan.MaxRelated)
	case !slices.Contains(scan.Categories, category):
		return fmt.Errorf("unknown category %q", category)
	case strings.TrimSpace(headline) == "" || strings.TrimSpace(attack) == "" || strings.TrimSpace(why) == "":
		return errors.New("headline, attack and why are required")
	}
	return nil
}
