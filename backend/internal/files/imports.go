package files

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// rawImport is an import as written: a Java/Kotlin name, a Go import path, a
// JS specifier, or a Python module with its leading dots and imported names.
type rawImport struct {
	spec     string
	dots     int
	names    []string
	template bool // Angular templateUrl: a file path, no extension guessing
}

var (
	javaImport = regexp.MustCompile(`(?m)^\s*import\s+(?:static\s+)?(\w+(?:\.\w+)*(?:\.\*)?)`)
	jspImport  = regexp.MustCompile(`<%@\s*page[^%]*?\bimport\s*=\s*"([^"]+)"`)

	goImportBlock  = regexp.MustCompile(`(?s)\bimport\s*\(([^)]*)\)`)
	goImportSingle = regexp.MustCompile(`(?m)^import\s+(?:[\w.]+\s+)?"([^"]+)"`)
	goQuoted       = regexp.MustCompile(`"([^"]+)"`)
	goModule       = regexp.MustCompile(`(?m)^module\s+"?([^\s"]+)"?`)

	templateURL = regexp.MustCompile(`\btemplateUrl\s*:\s*['"]([^'"]+)['"]`)

	pyImport     = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w.]+(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*[\w.]+(?:[ \t]+as[ \t]+\w+)?)*)`)
	pyFromImport = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#;]+)`)
)

// extractImports reads the imports of a file, by its type.
func extractImports(p string, body []byte) []rawImport {
	ext := strings.ToLower(path.Ext(p))
	var out []rawImport
	switch {
	case ext == ".java" || ext == ".kt" || ext == ".kts" || ext == ".groovy":
		for _, m := range javaImport.FindAllSubmatch(body, -1) {
			out = append(out, rawImport{spec: string(m[1])})
		}
	case ext == ".jsp" || ext == ".jspx" || ext == ".jspf":
		for _, m := range jspImport.FindAllSubmatch(body, -1) {
			for s := range strings.SplitSeq(string(m[1]), ",") {
				out = append(out, rawImport{spec: strings.TrimSpace(s)})
			}
		}
	case ext == ".go":
		for _, b := range goImportBlock.FindAllSubmatch(body, -1) {
			for _, m := range goQuoted.FindAllSubmatch(b[1], -1) {
				out = append(out, rawImport{spec: string(m[1])})
			}
		}
		for _, m := range goImportSingle.FindAllSubmatch(body, -1) {
			out = append(out, rawImport{spec: string(m[1])})
		}
	case jsExts[ext] || ext == ".tsx" || ext == ".jsx":
		for _, m := range jsSpecifier.FindAllSubmatch(body, -1) {
			out = append(out, rawImport{spec: string(m[1])})
		}
		for _, m := range templateURL.FindAllSubmatch(body, -1) {
			out = append(out, rawImport{spec: string(m[1]), template: true})
		}
	case ext == ".py":
		for _, m := range pyImport.FindAllSubmatch(body, -1) {
			for s := range strings.SplitSeq(string(m[1]), ",") {
				mod, _, _ := strings.Cut(strings.TrimSpace(s), " ")
				out = append(out, rawImport{spec: mod})
			}
		}
		for _, m := range pyFromImport.FindAllSubmatch(body, -1) {
			out = append(out, rawImport{spec: string(m[2]), dots: len(m[1]), names: pyNames(string(m[3]))})
		}
	}
	return out
}

// pyNames splits "a, b as c" or "(a,\n b)" into the imported names.
func pyNames(s string) []string {
	s = strings.Trim(strings.TrimSpace(s), "()")
	var names []string
	for part := range strings.SplitSeq(s, ",") {
		f := strings.Fields(strings.ReplaceAll(part, "\\", " "))
		if len(f) > 0 && f[0] != "*" {
			names = append(names, f[0])
		}
	}
	return names
}

// index is the set of scanned paths, searchable the ways imports and model
// requests name files.
type index struct {
	paths   map[string]bool
	dirs    map[string][]string // directory -> its scanned files, sorted
	dirSet  map[string]bool     // every directory holding a scanned file, at any depth
	suffix  map[string][]string // every slash-boundary path suffix -> paths, sorted
	dirSuf  map[string][]string // every slash-boundary directory suffix -> directories, sorted
	stem    map[string][]string // basename without its last extension -> paths, sorted
	symbols map[string][]string // declared symbol -> paths, sorted
	goMods  []goMod             // longest module path first
	pkgDirs map[string]bool     // directories holding a package.json
}

type goMod struct{ dir, module string }

func newIndex(paths []string) *index {
	ix := &index{
		paths: map[string]bool{}, dirs: map[string][]string{}, dirSet: map[string]bool{},
		suffix: map[string][]string{}, dirSuf: map[string][]string{}, stem: map[string][]string{},
		symbols: map[string][]string{}, pkgDirs: map[string]bool{},
	}
	for _, p := range paths { // sorted by the caller: every list below stays sorted
		ix.paths[p] = true
		d := dir(p)
		ix.dirs[d] = append(ix.dirs[d], p)
		for i := 0; i <= len(p); i++ {
			if i == 0 || p[i-1] == '/' {
				ix.suffix[p[i:]] = append(ix.suffix[p[i:]], p)
			}
		}
		base := path.Base(p)
		ix.stem[strings.TrimSuffix(base, path.Ext(base))] = append(ix.stem[strings.TrimSuffix(base, path.Ext(base))], p)
		if base == "package.json" {
			ix.pkgDirs[d] = true
		}
		for d := dir(p); d != "" && !ix.dirSet[d]; d = dir(d) {
			ix.dirSet[d] = true
		}
	}
	for d := range ix.dirSet {
		for i := 0; i < len(d); i++ {
			if i == 0 || d[i-1] == '/' {
				ix.dirSuf[d[i:]] = append(ix.dirSuf[d[i:]], d)
			}
		}
	}
	for _, v := range ix.dirSuf {
		slices.Sort(v)
	}
	return ix
}

func (ix *index) addGoMod(dir string, body []byte) {
	if m := goModule.FindSubmatch(body); m != nil {
		ix.goMods = append(ix.goMods, goMod{dir: dir, module: string(m[1])})
	}
}

func (ix *index) addSymbols(p string, syms []string) {
	for _, s := range syms {
		if l := ix.symbols[s]; len(l) == 0 || l[len(l)-1] != p {
			ix.symbols[s] = append(l, p)
		}
	}
}

// resolve maps a file's imports to scanned paths: sorted, deduplicated,
// never the file itself.
func (ix *index) resolve(from string, imps []rawImport) []string {
	ext := strings.ToLower(path.Ext(from))
	var out []string
	for _, imp := range imps {
		switch {
		case ext == ".go":
			out = append(out, ix.resolveGo(imp.spec)...)
		case ext == ".py":
			out = append(out, ix.resolvePython(from, imp)...)
		case jsExts[ext] || ext == ".tsx" || ext == ".jsx":
			out = append(out, ix.resolveJS(from, imp)...)
		default: // Java, Kotlin, Groovy, JSP
			out = append(out, ix.resolveJava(imp.spec)...)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if i, ok := slices.BinarySearch(out, from); ok {
		out = slices.Delete(out, i, i+1)
	}
	return out
}

// resolveJava finds a.b.C as **/a/b/C.java or .kt under any source root. A
// name that does not resolve is retried without its last part, for a static
// member (a.b.C.m) or a nested class (a.b.C.Inner). a.b.* is every class in
// a directory ending in a/b.
func (ix *index) resolveJava(spec string) []string {
	if pkg, ok := strings.CutSuffix(spec, ".*"); ok {
		var out []string
		for _, d := range ix.dirSuf[strings.ReplaceAll(pkg, ".", "/")] {
			for _, p := range ix.dirs[d] {
				if e := path.Ext(p); e == ".java" || e == ".kt" {
					out = append(out, p)
				}
			}
		}
		return out
	}
	parts := strings.Split(spec, ".")
	for n := len(parts); n >= 2 && n > len(parts)-2; n-- {
		rel := strings.Join(parts[:n], "/")
		if out := append(slices.Clone(ix.suffix[rel+".java"]), ix.suffix[rel+".kt"]...); len(out) > 0 {
			return out
		}
	}
	return nil
}

// resolveGo maps an import path to the non-test .go files of its directory,
// under the go.mod whose module path is the longest prefix of it.
func (ix *index) resolveGo(spec string) []string {
	for _, m := range ix.goMods {
		rel, ok := strings.CutPrefix(spec, m.module)
		if !ok || rel != "" && rel[0] != '/' {
			continue
		}
		var out []string
		for _, p := range ix.dirs[path.Join(m.dir, strings.TrimPrefix(rel, "/"))] {
			if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				out = append(out, p)
			}
		}
		return out
	}
	return nil
}

var jsTryExts = []string{".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}

// jsCompiled maps the extension an ESM TypeScript import names to the
// extensions of the source it means: "./x.js" is x.ts.
var jsCompiled = map[string][]string{".js": {".ts", ".tsx"}, ".jsx": {".tsx"}, ".mjs": {".mts"}, ".cjs": {".cts"}}

// resolveJS resolves relative specifiers, the "@/" and "~/" aliases (to src/
// of the nearest package.json, then to its directory), and bare specifiers
// whose first part is a directory of that package (baseUrl imports such as
// "src/app/x"). Package imports resolve to nothing.
func (ix *index) resolveJS(from string, imp rawImport) []string {
	spec := imp.spec
	var bases []string
	switch {
	case spec == "." || spec == ".." || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../"):
		bases = []string{path.Join(dir(from), spec)}
	case strings.HasPrefix(spec, "@/") || strings.HasPrefix(spec, "~/"):
		root := ix.pkgRoot(from)
		bases = []string{path.Join(root, "src", spec[2:]), path.Join(root, spec[2:])}
	case !strings.HasPrefix(spec, "@") && strings.Contains(spec, "/"):
		root := ix.pkgRoot(from)
		first, _, _ := strings.Cut(spec, "/")
		if !ix.dirSet[path.Join(root, first)] {
			return nil
		}
		bases = []string{path.Join(root, spec)}
	default:
		return nil
	}
	for _, b := range bases {
		if b == ".." || strings.HasPrefix(b, "../") {
			continue
		}
		if imp.template {
			if ix.paths[b] {
				return []string{b}
			}
			continue
		}
		if p, ok := ix.jsFile(b); ok {
			return []string{p}
		}
	}
	return nil
}

func (ix *index) jsFile(b string) (string, bool) {
	cands := []string{b}
	ext := path.Ext(b)
	for _, e := range jsCompiled[ext] {
		cands = append(cands, strings.TrimSuffix(b, ext)+e)
	}
	for _, e := range jsTryExts {
		cands = append(cands, b+e)
	}
	for _, e := range jsTryExts {
		cands = append(cands, b+"/index"+e)
	}
	for _, c := range cands {
		if ix.paths[c] && (jsExts[path.Ext(c)] || path.Ext(c) == ".tsx" || path.Ext(c) == ".jsx") {
			return c, true
		}
	}
	return "", false
}

// pkgRoot is the nearest directory above from holding a package.json, or the
// repository root.
func (ix *index) pkgRoot(from string) string {
	for d := dir(from); d != ""; d = dir(d) {
		if ix.pkgDirs[d] {
			return d
		}
	}
	return ""
}

// resolvePython maps an import to a.py, a/__init__.py and, for the imported
// names, a/name.py. Relative imports start at the file's package; absolute
// ones at the file's directory and each one above it up to the root, and
// failing those at any directory holding the top package (for a one-part
// name only a package directory, never a module file, so a local json.py
// does not stand in for the standard library's).
func (ix *index) resolvePython(from string, imp rawImport) []string {
	mod := strings.ReplaceAll(imp.spec, ".", "/")
	if imp.dots > 0 {
		root := dir(from)
		for range imp.dots - 1 {
			root = dir(root)
		}
		return ix.pyTargets(root, mod, imp.names)
	}
	for d := dir(from); ; d = dir(d) {
		if out := ix.pyTargets(d, mod, imp.names); len(out) > 0 {
			return out
		}
		if d == "" {
			break
		}
	}
	// An empty __init__.py is skipped, so the package's submodules are
	// looked up whether or not it was found.
	out := slices.Clone(ix.suffix[mod+"/__init__.py"])
	if strings.Contains(mod, "/") {
		out = append(out, ix.suffix[mod+".py"]...)
	}
	for _, n := range imp.names {
		out = append(out, ix.suffix[mod+"/"+n+".py"]...)
		out = append(out, ix.suffix[mod+"/"+n+"/__init__.py"]...)
	}
	return out
}

func (ix *index) pyTargets(root, mod string, names []string) []string {
	var cands []string
	m := path.Join(root, mod)
	if mod != "" {
		cands = append(cands, m+".py", m+"/__init__.py")
	}
	for _, n := range names {
		cands = append(cands, path.Join(m, n)+".py", path.Join(m, n, "__init__.py"))
	}
	var out []string
	for _, c := range cands {
		if ix.paths[c] {
			out = append(out, c)
		}
	}
	if len(out) == 0 && mod == "" && len(names) > 0 && ix.paths[path.Join(root, "__init__.py")] {
		out = append(out, path.Join(root, "__init__.py"))
	}
	return out
}

// dir is the directory of a slash path, "" at the root.
func dir(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}
