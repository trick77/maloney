package files

import (
	"cmp"
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
)

// An import line does not name everything a file leads to. Java, Kotlin and Go
// need none inside a package, dependency injection names an interface and never
// its implementation, and a Python package hands on names from its modules.
// Without these links an entry point and the query behind it are read in
// different calls, and the scan reports no flaw it cannot see whole.

// maxImplementations bounds the files linked for one interface or base class: a
// base everything extends must not drag the repository along.
const maxImplementations = 4

// linkFacts is what a file says about its links beyond its imports, kept so
// that no file is read twice. Java, Kotlin and Python fill the first part, Go
// its own.
type linkFacts struct {
	pkg    string              // Java, Kotlin: the declared package
	types  map[string][]string // declared type -> the names of its supertypes
	top    []string            // types, in Python all names, declared outside any other
	names  map[string]bool     // identifiers the text uses
	golang *goFacts
	stars  map[string]bool            // Python: modules imported with a star, as written
	attrs  map[string]map[string]bool // Python: names read off a name, a module's alias resolved
	// component is a class a container injects: of what an entry point leads
	// to, it is where the work is done.
	component bool
}

var (
	javaPackage   = regexp.MustCompile(`(?m)^\s*package\s+([\w.]+)`)
	javaType      = regexp.MustCompile(`\b(?:class|interface|enum|record|object)\s+([A-Z]\w*)`)
	javaName      = regexp.MustCompile(`\b[A-Z]\w*`)
	javaSuper     = regexp.MustCompile(`\b(?:extends|implements)\b|:`)
	javaNextDecl  = regexp.MustCompile(`\b(?:class|interface|object|fun|val|var|typealias)\b|@`)
	javaComponent = regexp.MustCompile(`@(?:Service|Repository|Component|Mapper|Named|Singleton|ApplicationScoped|RequestScoped|Stateless)\b|\bextends\s+\w*Repository\s*<`)

	kotlinAlias       = regexp.MustCompile(`(?m)^\s*import\s+([\w.]+)\s+as\s+(\w+)`)
	kotlinConstructor = regexp.MustCompile(`(?:@[\w.]+\s*)*(?:\b(?:public|protected|private|internal)\s+)?\bconstructor\b`)

	pyClass = regexp.MustCompile(`(?m)^[ \t]*class[ \t]+(\w+)[ \t]*(?:\[[^()\n]*\][ \t]*)?(?:\(([^)]*)\))?`)
	pyTop   = regexp.MustCompile(`(?m)^(?:(?:(?:async[ \t]+)?def|class)[ \t]+(\w+)|([A-Za-z_]\w*)[ \t]*(?::[^=\n]+)?=(?:[^=]|$))`)
	pyName  = regexp.MustCompile(`\b[A-Za-z_]\w*`)
	pyStar  = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]*\*`)
	pyAlias = regexp.MustCompile(`\b([\w.]+)[ \t]+as[ \t]+(\w+)`)
	pyAttr  = regexp.MustCompile(`\b\w+(?:\.\w+)+`)
)

func extractLinks(p string, body []byte) linkFacts {
	switch strings.ToLower(path.Ext(p)) {
	case ".java", ".kt":
		return javaLinks(string(body))
	case ".py":
		return pythonLinks(string(body))
	case ".go":
		return linkFacts{golang: parseGo(body)}
	}
	return linkFacts{}
}

func javaLinks(text string) linkFacts {
	text = javaCode(text)
	l := linkFacts{types: map[string][]string{}, names: nameSet(javaName, text), component: javaComponent.MatchString(text)}
	if m := javaPackage.FindStringSubmatch(text); m != nil {
		l.pkg = m[1]
	}
	alias := aliases(kotlinAlias, text)
	depth, at := 0, 0
	for _, m := range javaType.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		depth += strings.Count(text[at:m[0]], "{") - strings.Count(text[at:m[0]], "}")
		at = m[0]
		// A nested type is reached through its outer one: half the package may
		// have a Builder.
		if depth == 0 {
			l.top = append(l.top, name)
		}
		supers := l.types[name]
		for _, s := range javaSupers(typeHeader(text[m[1]:])) {
			supers = append(supers, cmp.Or(alias[s], s))
		}
		l.types[name] = supers
	}
	return l
}

// aliases maps each local name of the "x.Y as Z" re finds to the last part of
// what it stands for.
func aliases(re *regexp.Regexp, text string) map[string]string {
	out := map[string]string{}
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		out[m[2]] = m[1][strings.LastIndexByte(m[1], '.')+1:]
	}
	return out
}

// javaCode is Java or Kotlin text without its comments and string contents,
// each a space: they name types too, and hold braces and quotes.
func javaCode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	// until skips to behind end, or to the end of the text without one.
	until := func(i int, end string) int {
		if n := strings.Index(s[i:], end); n >= 0 {
			return i + n + len(end)
		}
		return len(s)
	}
	for i := 0; i < len(s); {
		switch rest := s[i:]; {
		case strings.HasPrefix(rest, "//"):
			i = until(i, "\n")
			b.WriteByte('\n')
		case strings.HasPrefix(rest, "/*"):
			i = until(i+2, "*/")
			b.WriteByte(' ')
		case strings.HasPrefix(rest, `"""`):
			i = until(i+3, `"""`)
			b.WriteByte(' ')
		case rest[0] == '"' || rest[0] == '\'':
			// To its end, at most that of its line.
			j := i + 1
			for j < len(s) && s[j] != rest[0] && s[j] != '\n' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j < len(s) && s[j] == rest[0] {
				j++
			}
			i = min(j, len(s))
			b.WriteByte(' ')
		default:
			b.WriteByte(rest[0])
			i++
		}
	}
	return b.String()
}

// maxHeader bounds how far typeHeader looks for the body of a type.
const maxHeader = 4096

// typeHeader is a type declaration's text between its name and its body,
// without what stands in parentheses or angle brackets: constructor parameters
// and type arguments name types that are no supertypes.
func typeHeader(s string) string {
	s = s[:min(len(s), maxHeader)]
	var b strings.Builder
	parens, angles := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '(':
			parens++
		case c == ')':
			if parens == 0 {
				return b.String()
			}
			parens--
		case parens > 0:
		case c == '<':
			angles++
		case c == '>':
			angles = max(angles-1, 0)
		case angles > 0:
		case c == '{' || c == '}' || c == ';':
			return b.String()
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// javaSupers are the simple names after extends, implements or Kotlin's colon.
func javaSupers(header string) []string {
	header = kotlinConstructor.ReplaceAllString(header, "")
	at := javaSuper.FindStringIndex(header)
	if at == nil {
		return nil
	}
	// A Kotlin class without a body runs into the next declaration.
	if next := javaNextDecl.FindStringIndex(header); next != nil {
		if next[0] < at[0] {
			return nil
		}
		header = header[:next[0]]
	}
	var out []string
	for s := range strings.FieldsFuncSeq(header[at[1]:], func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
		if s = s[strings.LastIndexByte(s, '.')+1:]; javaName.MatchString(s) {
			out = append(out, s)
		}
	}
	return out
}

func pythonLinks(text string) linkFacts {
	l := linkFacts{types: map[string][]string{}, names: nameSet(pyName, text), stars: map[string]bool{}, attrs: map[string]map[string]bool{}}
	for _, m := range pyTop.FindAllStringSubmatch(text, -1) {
		if n := m[1] + m[2]; n != "else" && n != "try" && n != "finally" { // else: x = 1
			l.top = append(l.top, n)
		}
	}
	for _, m := range pyStar.FindAllStringSubmatch(text, -1) {
		l.stars[m[1]] = true
	}
	alias := aliases(pyAlias, text)
	for _, chain := range pyAttr.FindAllString(text, -1) {
		parts := strings.Split(chain, ".")
		for i, n := range parts[1:] {
			on := cmp.Or(alias[parts[i]], parts[i])
			if l.attrs[on] == nil {
				l.attrs[on] = map[string]bool{}
			}
			l.attrs[on][n] = true
		}
	}
	for _, m := range pyClass.FindAllStringSubmatch(text, -1) {
		supers := l.types[m[1]]
		for s := range strings.SplitSeq(withoutBrackets(m[2]), ",") {
			// metaclass=ABCMeta is no base.
			if s = strings.TrimSpace(s); s != "" && !strings.Contains(s, "=") {
				s = s[strings.LastIndexByte(s, '.')+1:]
				supers = append(supers, cmp.Or(alias[s], s))
			}
		}
		l.types[m[1]] = supers
	}
	return l
}

// withoutBrackets drops type arguments, nested ones too.
func withoutBrackets(s string) string {
	depth := 0
	return strings.Map(func(r rune) rune {
		switch {
		case r == '[':
			depth++
		case r == ']':
			depth = max(depth-1, 0)
		case depth == 0:
			return r
		}
		return -1
	}, s)
}

func nameSet(re *regexp.Regexp, text string) map[string]bool {
	out := map[string]bool{}
	for _, n := range re.FindAllString(text, -1) {
		out[n] = true
	}
	return out
}

// typeDecl is a type by the file that declares it: two packages may use one
// name.
type typeDecl struct{ path, name string }

// linker adds the links beyond imports to the kept files.
type linker struct {
	ctx    context.Context // ends the walk early; link reports it
	kept   []facts
	byPath map[string]*facts
	ix     *index
	// preferred are, per file, the links that go before its others: an
	// implementation, a file declaring a name it uses.
	preferred map[string]map[string]bool
}

// link completes every file's Imports, which hold its resolved imports, and
// ranks them (File.ranked). The error is ctx's.
func link(ctx context.Context, kept []facts, byPath map[string]*facts, ix *index) error {
	l := &linker{ctx: ctx, kept: kept, byPath: byPath, ix: ix, preferred: map[string]map[string]bool{}}
	l.javaPackages()
	l.pythonPackages()
	l.subtypes()
	l.goPackages()
	if err := ctx.Err(); err != nil {
		return err
	}
	for i := range kept {
		f := &kept[i]
		slices.Sort(f.Imports)
		f.Imports = slices.Compact(f.Imports)
		first := func(p string) int {
			if g := byPath[p]; l.preferred[f.Path][p] || g.Sink || g.links.component {
				return 0
			}
			return 1
		}
		f.ranked = slices.Clone(f.Imports)
		slices.SortStableFunc(f.ranked, func(a, b string) int { return cmp.Compare(first(a), first(b)) })
	}
	return nil
}

func (l *linker) add(f *facts, paths []string, prefer bool) {
	for _, p := range paths {
		if p == f.Path {
			continue
		}
		f.Imports = append(f.Imports, p)
		if prefer {
			if l.preferred[f.Path] == nil {
				l.preferred[f.Path] = map[string]bool{}
			}
			l.preferred[f.Path][p] = true
		}
	}
}

// javaPackages links a Java or Kotlin file to the types it uses from its own
// package: those of its directory, and of the package's other directories
// (src/main/java beside src/main/kotlin) only for a name its own lacks.
func (l *linker) javaPackages() {
	types := map[typeDecl][]string{} // package and type -> files
	for _, f := range l.kept {
		if f.links.pkg != "" {
			for _, name := range f.links.top {
				k := typeDecl{f.links.pkg, name}
				types[k] = append(types[k], f.Path)
			}
		}
	}
	for i := range l.kept {
		f := &l.kept[i]
		if f.links.pkg == "" {
			continue
		}
		imported := map[string]bool{} // an explicit import hides the package's own
		for _, imp := range f.imports {
			imported[imp.spec[strings.LastIndexByte(imp.spec, '.')+1:]] = true
		}
		for name := range f.links.names {
			if _, own := f.links.types[name]; own || imported[name] {
				continue
			}
			paths := types[typeDecl{f.links.pkg, name}]
			var near []string
			for _, p := range paths {
				if dir(p) == dir(f.Path) {
					near = append(near, p)
				}
			}
			if len(near) > 0 {
				paths = near
			}
			l.add(f, paths, false)
		}
	}
}

// pythonPackages links a file that imports from a package to the modules whose
// names the package's __init__.py hands on, through nested packages too.
func (l *linker) pythonPackages() {
	isInit := func(p string) bool { return path.Base(p) == "__init__.py" }
	imports := map[string][]string{} // as resolved, without what is added here
	for _, f := range l.kept {
		if isInit(f.Path) {
			imports[f.Path] = slices.Clone(f.Imports)
		}
	}
	for i := range l.kept {
		f := &l.kept[i]
		if f.links.names == nil || isInit(f.Path) || path.Ext(f.Path) != ".py" {
			continue
		}
		for _, imp := range f.imports {
			// What f takes from the package: the names of its import line, all it
			// uses for a star, and what it reads off the package's own name.
			takes := map[string]bool{}
			for _, n := range imp.names {
				takes[n] = true
			}
			if f.links.stars[strings.Repeat(".", imp.dots)+imp.spec] {
				takes = f.links.names
			}
			seen := map[string]bool{}
			queue := l.ix.resolvePython(f.Path, imp)
			for len(queue) > 0 {
				p := queue[0]
				queue = queue[1:]
				if seen[p] || !isInit(p) {
					continue
				}
				seen[p] = true
				attrs := f.links.attrs[path.Base(dir(p))]
				for _, q := range imports[p] {
					if slices.ContainsFunc(l.byPath[q].links.top, func(n string) bool { return takes[n] || attrs[n] }) {
						l.add(f, []string{q}, true)
					}
					queue = append(queue, q)
				}
			}
		}
	}
}

// subtypes links a file that uses an interface or base class to what implements
// it, at any depth (an abstract class between them). Both sides are told by
// their links so far, so an equal name elsewhere is no match.
func (l *linker) subtypes() {
	subs := map[typeDecl][]typeDecl{}
	for _, f := range l.kept {
		for name, supers := range f.links.types {
			for _, s := range supers {
				for _, p := range append([]string{f.Path}, f.Imports...) {
					if _, ok := l.byPath[p].links.types[s]; ok && (p != f.Path || s != name) {
						k := typeDecl{p, s}
						subs[k] = append(subs[k], typeDecl{f.Path, name})
					}
				}
			}
		}
	}
	if len(subs) == 0 {
		return
	}
	below := map[typeDecl][]string{}
	for i := range l.kept {
		f := &l.kept[i]
		if l.ctx.Err() != nil {
			return
		}
		var found []string
		// Its own types too: a controller may declare the interface it uses.
		for _, p := range slices.Compact(slices.Sorted(slices.Values(append([]string{f.Path}, f.Imports...)))) {
			for name := range l.byPath[p].links.types {
				k := typeDecl{p, name}
				if !f.links.names[name] || len(subs[k]) == 0 {
					continue
				}
				if _, ok := below[k]; !ok {
					below[k] = l.implementations(k, subs)
				}
				found = append(found, below[k]...)
			}
		}
		l.add(f, found, true)
	}
}

// implementations are the files of the types below t, at most
// maxImplementations.
func (l *linker) implementations(t typeDecl, subs map[typeDecl][]typeDecl) []string {
	seen := map[typeDecl]bool{t: true}
	queue := slices.Clone(subs[t])
	var out []string
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s.path)
		queue = append(queue, subs[s]...)
	}
	return l.bound(out)
}

// bound keeps the first maxImplementations of paths, those with a sink first,
// then by path.
func (l *linker) bound(paths []string) []string {
	slices.Sort(paths)
	paths = slices.Compact(paths)
	slices.SortStableFunc(paths, func(a, b string) int {
		rank := func(p string) int {
			if l.byPath[p].Sink {
				return 0
			}
			return 1
		}
		return cmp.Compare(rank(a), rank(b))
	})
	return paths[:min(len(paths), maxImplementations)]
}
