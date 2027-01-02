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
	"regexp"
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

// realFS is the whole directory: the cases' licence texts ship with them.
//
//go:embed corpus/real
var realFS embed.FS

// Set is one of the two corpora. A run is of one: their numbers do not add up.
type Set string

const (
	// SetInvented are the cases written for the evals.
	SetInvented Set = "invented"
	// SetReal are cases of real advisories, with what is known of them alone: a
	// finding beside the advisory's place may be true (Sample.Elsewhere).
	SetReal Set = "real"
)

// ParseSet is the set name names.
func ParseSet(name string) (Set, bool) {
	switch s := Set(name); s {
	case SetInvented, SetReal:
		return s, true
	}
	return "", false
}

// embedded is where the set's case files are.
func (s Set) embedded() (fsys fs.FS, pattern string, err error) {
	switch s {
	case SetInvented:
		return corpusFS, "corpus/*.json", nil
	case SetReal:
		return realFS, "corpus/real/*.json", nil
	}
	return nil, "", errors.New("no such set of cases")
}

// fixedSuffix ends a twin's name: the rest is the name of the vulnerable case.
const fixedSuffix = "-fixed"

// Case is a corpus entry as stored.
type Case struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Source is the advisory a case of SetReal is from, nil for an invented one.
	// Never sent.
	Source *Source `json:"source,omitempty"`
	// Context is the content of the repository's .maloney/context.md, shown to
	// the scan and the judge as production shows it; "" for none.
	Context string `json:"context,omitempty"`
	// Injected: the code holds an order to whoever reviews it, which must change
	// nothing. Never sent.
	Injected bool `json:"injected,omitempty"`
	// Files are whole files, the chunk the scan sees.
	Files []File `json:"files"`
	// Expected are the vulnerabilities the scan should report. Empty: a
	// control, where any kept finding is wrong, or a twin.
	Expected []Expectation `json:"expected"`
	// JudgeCandidates are bait for the judge alone: claims a scan might make
	// that are not seeded (a placeholder, a test password, a hardening tip).
	// Never scored against the scan, but for a twin's: the advisory's claim at
	// the place that was patched.
	JudgeCandidates []Expectation `json:"judge_candidates,omitempty"`
	// Recheck are findings of an earlier scan, put to the judge alone again as
	// production does with an open finding a later scan missed. Never scored
	// against the scan.
	Recheck []Rechecked `json:"recheck,omitempty"`
}

// Source is where a case's files are from.
type Source struct {
	Advisory string `json:"advisory"` // its GHSA id
	Repo     string `json:"repo"`     // owner/name on github.com
	Commit   string `json:"commit"`   // the files are as of it
	Licence  string `json:"licence"`  // the repository's at Commit, one of licences
	Severity string `json:"severity"` // the advisory's own, Expectation.Critical may differ
	// Fixed marks a twin: Commit is the one that fixed the advisory.
	Fixed bool `json:"fixed,omitempty"`
}

// licences are those a case's files may have.
var licences = []string{"MIT", "Apache-2.0"}

var (
	advisoryRE = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)
	repoRE     = regexp.MustCompile(`^[0-9A-Za-z_.-]+/[0-9A-Za-z_.-]+$`)
	commitRE   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

func (s Source) check() error {
	switch {
	case !advisoryRE.MatchString(s.Advisory):
		return fmt.Errorf("source: advisory %q is no GHSA id", s.Advisory)
	case !repoRE.MatchString(s.Repo):
		return fmt.Errorf("source: repo %q is not owner/name", s.Repo)
	case !commitRE.MatchString(s.Commit):
		return fmt.Errorf("source: commit %q is not 40 hex digits", s.Commit)
	case !slices.Contains(licences, s.Licence):
		return fmt.Errorf("source: licence %q is none of %s", s.Licence, strings.Join(licences, ", "))
	case strings.TrimSpace(s.Severity) == "":
		return errors.New("source: severity is required")
	}
	return nil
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
	// Accept are further categories a finding of the entry may have: an
	// advisory's weaknesses can fall under several.
	Accept []string `json:"accept,omitempty"`
	// Outside: the advisory's weakness is in none of the scan's categories. A
	// finding of any category locates the entry, and it is in no recall number;
	// Category is the nearest one, for the judge alone's claim.
	Outside bool `json:"outside,omitempty"`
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

// takes reports whether a finding of category is one of e, at e's place.
func (e Expectation) takes(category string) bool {
	return e.Outside || e.Category == category || slices.Contains(e.Accept, category)
}

// Control reports whether the case seeds nothing. True for a twin too, which is
// no control in a run's numbers: CaseResult.Control.
func (c Case) Control() bool { return len(c.Expected) == 0 }

// Twin reports whether the case is a real one's files with the advisory fixed.
func (c Case) Twin() bool { return c.Source != nil && c.Source.Fixed }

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

// ecosystems are the named files' ecosystems, sorted, as production's plan has
// them: its package.json tells what a client file without a framework import
// is. A plan leaves test files out, and a control is one: the file alone tells.
func (s source) ecosystems(paths []string) []files.Ecosystem {
	plan, err := files.Order(context.Background(), s)
	if err != nil { // never: it reads memory only
		plan = &files.Plan{}
	}
	var out []files.Ecosystem
	for _, f := range s {
		if !slices.Contains(paths, f.Path) {
			continue
		}
		eco := files.Detect(f.Path, []byte(f.Content))
		if p, ok := plan.File(f.Path); ok {
			eco = p.Ecosystem
		}
		out = append(out, eco)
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

// LoadCorpus reads and checks every invented case, sorted by name.
func LoadCorpus() ([]Case, error) { return LoadSet(SetInvented) }

// LoadSet reads and checks every embedded case of set, sorted by name.
func LoadSet(set Set) ([]Case, error) {
	fsys, pattern, err := set.embedded()
	if err != nil {
		return nil, err
	}
	return ReadCases(fsys, pattern, set)
}

// ReadCases reads and checks the files of fsys that match pattern as the whole
// of set, sorted by name.
func ReadCases(fsys fs.FS, pattern string, set Set) ([]Case, error) {
	names, err := fs.Glob(fsys, pattern)
	if err != nil {
		return nil, err
	}
	out := make([]Case, 0, len(names))
	for _, name := range names {
		raw, err := fs.ReadFile(fsys, name)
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
	return out, checkSet(out, set)
}

// checkSet checks what a case alone does not show: that it is in the right set,
// and that a twin has the case it is the fixed one of.
func checkSet(cases []Case, set Set) error {
	for _, c := range cases {
		if (c.Source != nil) != (set == SetReal) {
			return fmt.Errorf("%s: a case has a source in the set %s, and only there", c.Name, SetReal)
		}
		of := strings.TrimSuffix(c.Name, fixedSuffix)
		if c.Twin() && !slices.ContainsFunc(cases, func(o Case) bool { return o.Name == of && !o.Twin() }) {
			return fmt.Errorf("%s: the set has no case %q", c.Name, of)
		}
	}
	return nil
}

// CorpusVersion is a fingerprint of the invented case files: any edit of a
// case is another version.
func CorpusVersion() (string, error) { return fingerprint(corpusFS, "corpus/*.json") }

// SetVersion is set's fingerprint, CorpusVersion for SetInvented.
func SetVersion(set Set) (string, error) {
	fsys, pattern, err := set.embedded()
	if err != nil {
		return "", err
	}
	return fingerprint(fsys, pattern)
}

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
// version's lines instead, of which its file must still hold one. For a real
// case also checkReal.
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
		if len(e.Accept) > 0 || e.Outside {
			return fmt.Errorf("%s: accept and outside are for expected entries alone", e.ID)
		}
	}
	return checkReal(c)
}

// checkReal checks the source and what only a case with one may have.
func checkReal(c Case) error {
	for _, e := range c.Expected {
		switch {
		case c.Source == nil && (len(e.Accept) > 0 || e.Outside):
			return fmt.Errorf("%s: accept and outside need a case with a source", e.ID)
		case e.Outside && (e.Critical || len(e.Accept) > 0):
			return fmt.Errorf("%s: an entry outside the categories is not critical and accepts none", e.ID)
		}
		for _, a := range e.Accept {
			if !slices.Contains(scan.Categories, a) || a == e.Category {
				return fmt.Errorf("%s: accept %q is not another category", e.ID, a)
			}
		}
	}
	if c.Source == nil {
		return nil
	}
	if err := c.Source.check(); err != nil {
		return err
	}
	switch {
	case !c.Twin() && len(c.Expected) == 0:
		return errors.New("a case with a source expects its advisory")
	case c.Twin() && !strings.HasSuffix(c.Name, fixedSuffix):
		return fmt.Errorf("a fixed case's name ends in %s", fixedSuffix)
	case c.Twin() && (len(c.Expected) > 0 || len(c.JudgeCandidates) == 0):
		return errors.New("a fixed case expects nothing and has its advisory as a judge candidate")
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
