package files

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"

	"github.com/trick77/maloney/internal/gitrepo"
)

// MaxImportsPerEntry bounds the files placed right after one entry point: its
// imports, then theirs, breadth-first. A controller, its service and its
// repository then land in one chunk; a file that imports half the repository
// does not drag it along.
const MaxImportsPerEntry = 8

// maxVisits bounds the files one entry point's walk looks at.
const maxVisits = 8 * MaxImportsPerEntry

// Bounds on what is placed before the entry points: the files that decide who
// may do what, and what each leads to. Few, so that a broad match neither pushes
// the entry points behind the chunk limit nor takes their services from them.
const (
	maxAuthFirst    = 20
	maxLinksPerAuth = 3
	// maxOwnAuth is how many entry points a file deciding on access may serve
	// and still stay behind them: it is their service, which asks who the user
	// is, and no check all of them share.
	maxOwnAuth = 2
)

// maxSymbolsPerFile bounds the declarations kept per file for Resolve.
const maxSymbolsPerFile = 256

// Source is what a plan is built from; *gitrepo.Tree is one.
type Source interface {
	// Entries is every entry of the tree. Not modified.
	Entries() []gitrepo.Entry
	Read(ctx context.Context, path string, maxBytes int64) ([]byte, error)
}

var _ Source = (*gitrepo.Tree)(nil)

// File is one scanned file of a plan.
type File struct {
	Path       string
	Ecosystem  Ecosystem
	EntryPoint bool
	Sink       bool
	// Auth: it checks a token, a login or a right (AuthPatterns). Never a
	// client file: a check in the browser protects nothing.
	Auth bool
	// Client: the file runs in a browser only (sideOf).
	Client bool
	// Quiet: client code without a sink. A scan does not read it on its own;
	// it stays in the plan, so that the judge can still ask for it.
	Quiet bool
	// Imports are the scanned files this one leads to, sorted: those it
	// imports, and those no import line names (link).
	Imports []string

	ranked []string // Imports, the ones to read first in front
}

// Skipped is a file left out of the scan, with its reason.
type Skipped struct {
	Path   string
	Reason string
}

// Plan is the scan order of one tree: the same tree always yields the same
// Files. A scan reads Files but the quiet ones or, in that order, some of them.
type Plan struct {
	Files []File
	// Skipped is sorted by path.
	Skipped []Skipped
	// SkippedByReason counts Skipped per reason.
	SkippedByReason map[string]int

	at map[string]int // path -> index in Files
	ix *index
	// backend: a file is code of a backend.
	backend bool
}

// Paths is the scan order of the files a scan reads, the quiet ones left out.
func (p *Plan) Paths() []string {
	out := make([]string, 0, len(p.Files))
	for _, f := range p.Files {
		if !f.Quiet {
			out = append(out, f.Path)
		}
	}
	return out
}

// ClientOnly reports whether the tree holds client code and no backend.
func (p *Plan) ClientOnly() bool {
	return !p.backend && slices.ContainsFunc(p.Files, func(f File) bool { return f.Client })
}

// HashPaths identifies the ordered list of files a scan reads: hex SHA-256
// over the paths, NUL-separated. The plan's order also depends on pattern
// tables in code, so a release can change it under a running scan; a stored
// cursor counts in the list whose hash it was stored with, and is void under
// another.
func HashPaths(paths []string) string {
	h := sha256.New()
	for i, p := range paths {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Importers are the files that lead to one of changed directly (File.Imports),
// in scan order: of each changed file the first limit ones, entry points before
// others, as that is where the input arrives. Files not in may neither count nor
// come.
func (p *Plan) Importers(changed []string, limit int, may map[string]bool) []string {
	left := make(map[string]int, len(changed))
	for _, c := range changed {
		left[c] = limit
	}
	taken := map[string]bool{}
	for _, entry := range []bool{true, false} {
		for _, f := range p.Files {
			if f.EntryPoint != entry || !may[f.Path] {
				continue
			}
			for _, imp := range f.Imports {
				if left[imp] > 0 {
					left[imp]--
					taken[f.Path] = true
				}
			}
		}
	}
	var out []string
	for _, f := range p.Files {
		if taken[f.Path] {
			out = append(out, f.Path)
		}
	}
	return out
}

// ImportsOf are the files the given ones lead to directly, of each the first
// limit as Order ranks them, entry points last as Order leaves them out behind
// another one. Files not in may neither count nor come. A file may be in it
// more than once.
func (p *Plan) ImportsOf(paths []string, limit int, may map[string]bool) []string {
	var out []string
	for _, c := range paths {
		f, _ := p.File(c)
		n := limit
		for _, entry := range []bool{false, true} {
			for _, imp := range f.ranked {
				if g, _ := p.File(imp); n > 0 && may[imp] && g.EntryPoint == entry {
					out = append(out, imp)
					n--
				}
			}
		}
	}
	return out
}

// File returns the scanned file at path.
func (p *Plan) File(path string) (File, bool) {
	i, ok := p.at[path]
	if !ok {
		return File{}, false
	}
	return p.Files[i], true
}

// generatedHeader marks generated source in its leading comment: Go's "Code
// generated ... DO NOT EDIT.", OpenAPI/Swagger/protoc banners, and the usual
// "auto-generated, do not edit". Only source files are checked, and only
// their first headerBytes: a CI file or Makefile that mentions protoc, or a
// source file that talks about generated code further down, is scanned.
var generatedHeader = regexp.MustCompile(`(?m:^// Code generated .* DO NOT EDIT\.$)` +
	`|(?i:generated by (?:the )?(?:openapi[- ]generator|swagger[- ]codegen|protoc|protocol buffer compiler|nswag|orval|openapi-typescript))` +
	`|(?is:(?:auto-?generated|code generated|generated by).{0,200}do not (?:edit|modify))`)

// headerBytes is how much of a file the generated-header check reads.
const headerBytes = 600

type facts struct {
	File
	imports []rawImport
	links   linkFacts
}

// Order builds the plan, server code before client code. Of the server code
// first the files that decide on access, are no entry points and serve none or
// more than maxOwnAuth of them (by path, at most maxAuthFirst), each followed by
// up to maxLinksPerAuth files it leads to; then the entry-point files (by path),
// each followed by the files it leads to (File.Imports) that are not placed yet
// and are no entry points themselves (breadth-first, at most
// MaxImportsPerEntry); then the remaining files with a sink or deciding on
// access (by path); then the rest (by path). Of the client code the files with a
// sink, then the quiet ones: what it can do to other users shows in a sink,
// while a server's missing check shows in no pattern. A file that cannot be
// read, holds a NUL byte or carries a generated-code header is skipped with its reason; the checks run on the
// text Decode gives. A ctx error fails the plan, and so does a source that
// answers no read any more (gitrepo.ErrReaderBroken): skipping every file
// after it would cut the plan short and change its Hash.
func Order(ctx context.Context, src Source) (*Plan, error) {
	entries := slices.Clone(src.Entries())
	slices.SortFunc(entries, func(a, b gitrepo.Entry) int { return cmp.Compare(a.Path, b.Path) })
	layout := NewLayout(entries)
	mods := readModules(ctx, src, entries, layout)

	plan := &Plan{SkippedByReason: map[string]int{}, at: map[string]int{}}
	skip := func(p, reason string) {
		plan.Skipped = append(plan.Skipped, Skipped{Path: p, Reason: reason})
		plan.SkippedByReason[reason]++
	}

	var kept []facts
	symbols := map[string][]string{}
	goMods := map[string][]byte{}
	for _, e := range entries {
		if reason := Classify(e, layout); reason != "" {
			skip(e.Path, reason)
			continue
		}
		body, err := src.Read(ctx, e.Path, MaxFileSize)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("order: %w", ctxErr)
			}
			if errors.Is(err, gitrepo.ErrReaderBroken) {
				return nil, fmt.Errorf("order: %w", err)
			}
			skip(e.Path, ReasonUnreadable)
			continue
		}
		text, ok := Decode(body)
		if !ok {
			skip(e.Path, ReasonBinary)
			continue
		}
		body = []byte(text)
		eco := Detect(e.Path, body)
		if eco != Other && generatedHeader.Match(body[:min(len(body), headerBytes)]) {
			skip(e.Path, ReasonGenerated)
			continue
		}
		runs, eco := mods.sideOf(e.Path, eco, body)
		f := facts{File: File{Path: e.Path, Ecosystem: eco, Client: runs == clientSide},
			imports: extractImports(e.Path, body), links: extractLinks(e.Path, body)}
		f.EntryPoint, f.Sink = signals(f.Ecosystem, e.Path, body)
		f.Auth = !f.Client && anyMatch(AuthPatterns[f.Ecosystem], e.Path, body)
		if f.Client {
			// A page or a JSON file is of no framework's ecosystem itself.
			f.Sink = f.Sink || anyMatch(clientSinks, e.Path, body)
			f.Quiet = !f.Sink
		}
		plan.backend = plan.backend || backend(f.File, runs)
		symbols[e.Path] = declarations(e.Path, body)
		if path.Base(e.Path) == "go.mod" {
			goMods[dir(e.Path)] = body
		}
		kept = append(kept, f)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}

	paths := make([]string, len(kept))
	for i, f := range kept {
		paths[i] = f.Path
	}
	ix := newIndex(paths)
	for _, p := range paths {
		ix.addSymbols(p, symbols[p])
	}
	for _, d := range slices.Sorted(maps.Keys(goMods)) {
		ix.addGoMod(d, goMods[d])
	}
	slices.SortStableFunc(ix.goMods, func(a, b goMod) int { return cmp.Compare(len(b.module), len(a.module)) })
	plan.ix = ix

	byPath := make(map[string]*facts, len(kept))
	for i := range kept {
		kept[i].Imports = ix.resolve(kept[i].Path, kept[i].imports)
		byPath[kept[i].Path] = &kept[i]
	}
	if err := link(ctx, kept, byPath, ix); err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}

	place := func(f *facts) {
		plan.at[f.Path] = len(plan.Files)
		plan.Files = append(plan.Files, f.File)
	}
	placed := func(p string) bool { _, ok := plan.at[p]; return ok }
	placeWithLinks := func(f *facts, limit int) {
		place(f)
		// Breadth-first through the imports, placed or not, so a file placed
		// by an earlier entry point still leads to its imports. Another entry
		// point is neither placed nor walked: it keeps its own slot and walk,
		// so a routes file importing many controllers does not spend the
		// bound on them and strand their services. The walk is bounded too: a
		// hub imported everywhere must not make each entry point visit the
		// whole repository.
		seen := map[string]bool{f.Path: true}
		queue := slices.Clone(f.ranked)
		for n := 0; len(queue) > 0 && n < limit && len(seen) <= maxVisits; {
			p := queue[0]
			queue = queue[1:]
			if seen[p] || byPath[p].EntryPoint || byPath[p].Client {
				continue
			}
			seen[p] = true
			if !placed(p) {
				place(byPath[p])
				n++
			}
			queue = append(queue, byPath[p].ranked...)
		}
	}
	// Every entry point rests on who may do what, so the files that decide it
	// are not left to the tail the chunk limit cuts.
	serves := map[string]int{} // file -> the entry points that lead to it
	for i := range kept {
		if kept[i].EntryPoint && !kept[i].Client {
			for _, p := range kept[i].Imports {
				serves[p]++
			}
		}
	}
	first := 0
	for i := range kept {
		f := &kept[i]
		if own := serves[f.Path] > 0 && serves[f.Path] <= maxOwnAuth; own || !f.Auth || f.EntryPoint {
			continue
		}
		if !placed(f.Path) && first < maxAuthFirst {
			placeWithLinks(f, maxLinksPerAuth)
			first++
		}
	}
	for i := range kept {
		if kept[i].EntryPoint && !kept[i].Client {
			placeWithLinks(&kept[i], MaxImportsPerEntry)
		}
	}
	for _, client := range []bool{false, true} {
		for _, signal := range []bool{true, false} {
			for i := range kept {
				if !placed(kept[i].Path) && kept[i].Client == client && (!signal || kept[i].Sink || kept[i].Auth) {
					place(&kept[i])
				}
			}
		}
	}
	return plan, nil
}

// Declarations of a type, function or constant, per language family.
var (
	javaDecl = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:class|interface|enum|record|object)\s+([A-Za-z_]\w*)`),
		regexp.MustCompile(`(?m)^\s*(?:public|protected|private)\s+(?:(?:static|final|abstract|synchronized|default)\s+)*[\w<>\[\],.? ]+?\s+(\w+)\s*\(`),
		regexp.MustCompile(`\bfun\s+(?:<[^>]*>\s*)?(?:\w+\.)?(\w+)\s*\(`),
	}
	goDecl = []*regexp.Regexp{
		regexp.MustCompile(`(?m)^func\s+(?:\([^)]*\)\s*)?(\w+)`),
		regexp.MustCompile(`(?m)^type\s+(\w+)`),
	}
	jsDecl = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:class|interface|enum)\s+([A-Za-z_$][\w$]*)`),
		regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\*?\s+([A-Za-z_$][\w$]*)`),
		regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:const|let|var|type)\s+([A-Za-z_$][\w$]*)\s*[=:]`),
	}
	pyDecl = []*regexp.Regexp{
		regexp.MustCompile(`(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)`),
		regexp.MustCompile(`(?m)^[ \t]*class[ \t]+(\w+)`),
	}
)

// declarations lists the symbols a file declares, sorted, deduplicated,
// bounded.
func declarations(p string, body []byte) []string {
	var res []*regexp.Regexp
	switch ext := path.Ext(p); {
	case ext == ".go":
		res = goDecl
	case ext == ".py":
		res = pyDecl
	case jsExts[ext] || ext == ".tsx" || ext == ".jsx":
		res = jsDecl
	case ext == ".java" || ext == ".kt" || ext == ".groovy":
		res = javaDecl
	}
	var out []string
	for _, re := range res {
		for _, m := range re.FindAllSubmatch(body, -1) {
			out = append(out, string(m[1]))
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxSymbolsPerFile)]
}
