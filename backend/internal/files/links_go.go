package files

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxMethodFiles is in how many files of a package a method name may be
// declared and still link a call to them: without types, a call to Get or
// Close says nothing about which one it reaches.
const maxMethodFiles = 3

// signature is a method's parameter and result counts. Types are not compared:
// the same one is spelled differently in two packages.
type signature struct{ params, results int }

// goFacts is what one Go file declares and uses, by syntax alone.
type goFacts struct {
	top     []string                        // package-level functions, types, variables, constants
	methods map[string]map[string]signature // receiver type -> its methods in this file
	ifaces  map[string]*goIface
	embeds  map[string][]string        // struct -> embedded types of its package
	idents  map[string]bool            // unqualified identifiers used
	pkgRefs map[string]map[string]bool // import path -> names used from it
	selects map[string]bool            // fields and methods selected on a value
}

type goIface struct {
	methods map[string]signature
	embeds  []goEmbed
}

// goEmbed is an embedded interface; spec is "" for one of the same package.
type goEmbed struct{ spec, name string }

var goMajor = regexp.MustCompile(`^v\d+$`)

// parseGo reads a file as far as it parses: a syntax error leaves the rest out.
func parseGo(body []byte) *goFacts {
	f, _ := parser.ParseFile(token.NewFileSet(), "", body, parser.SkipObjectResolution)
	g := &goFacts{
		methods: map[string]map[string]signature{}, ifaces: map[string]*goIface{}, embeds: map[string][]string{},
		idents: map[string]bool{}, pkgRefs: map[string]map[string]bool{}, selects: map[string]bool{},
	}
	if f == nil {
		return g
	}
	imports := map[string]string{} // local name -> import path
	for _, imp := range f.Imports {
		spec, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(spec)
		if goMajor.MatchString(name) {
			name = path.Base(path.Dir(spec))
		}
		if imp.Name != nil {
			name = imp.Name.Name
		}
		imports[name] = spec
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				g.top = append(g.top, d.Name.Name)
			} else if len(d.Recv.List) > 0 {
				if recv := typeName(d.Recv.List[0].Type); recv != "" {
					if g.methods[recv] == nil {
						g.methods[recv] = map[string]signature{}
					}
					g.methods[recv][d.Name.Name] = signatureOf(d.Type)
				}
			}
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.ValueSpec:
					for _, n := range s.Names {
						g.top = append(g.top, n.Name)
					}
				case *ast.TypeSpec:
					g.top = append(g.top, s.Name.Name)
					g.addType(s, imports)
				}
			}
		}
	}
	g.uses(f, imports)
	return g
}

// uses records the names n uses. What stands left of a selector is walked by
// itself: the name right of it is no identifier of the package.
func (g *goFacts) uses(n ast.Node, imports map[string]string) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ImportSpec:
			return false
		case *ast.Ident:
			g.idents[n.Name] = true
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && imports[x.Name] != "" {
				spec := imports[x.Name]
				if g.pkgRefs[spec] == nil {
					g.pkgRefs[spec] = map[string]bool{}
				}
				g.pkgRefs[spec][n.Sel.Name] = true
				return false
			}
			g.selects[n.Sel.Name] = true
			g.uses(n.X, imports)
			return false
		}
		return true
	})
}

func (g *goFacts) addType(s *ast.TypeSpec, imports map[string]string) {
	switch t := s.Type.(type) {
	case *ast.InterfaceType:
		i := &goIface{methods: map[string]signature{}}
		for _, m := range t.Methods.List {
			switch mt := m.Type.(type) {
			case *ast.FuncType:
				for _, n := range m.Names {
					i.methods[n.Name] = signatureOf(mt)
				}
			case *ast.Ident:
				i.embeds = append(i.embeds, goEmbed{name: mt.Name})
			case *ast.SelectorExpr:
				if x, ok := mt.X.(*ast.Ident); ok && imports[x.Name] != "" {
					i.embeds = append(i.embeds, goEmbed{spec: imports[x.Name], name: mt.Sel.Name})
				}
			}
		}
		g.ifaces[s.Name.Name] = i
	case *ast.StructType:
		for _, f := range t.Fields.List {
			if len(f.Names) == 0 {
				if n := typeName(f.Type); n != "" {
					g.embeds[s.Name.Name] = append(g.embeds[s.Name.Name], n)
				}
			}
		}
	}
}

// typeName is the name of a type of the same package behind a pointer or type
// arguments, "" for any other.
func typeName(e ast.Expr) string {
	for {
		switch t := e.(type) {
		case *ast.StarExpr:
			e = t.X
		case *ast.ParenExpr:
			e = t.X
		case *ast.IndexExpr:
			e = t.X
		case *ast.IndexListExpr:
			e = t.X
		case *ast.Ident:
			return t.Name
		default:
			return ""
		}
	}
}

func signatureOf(t *ast.FuncType) signature {
	count := func(l *ast.FieldList) int {
		if l == nil {
			return 0
		}
		return l.NumFields()
	}
	return signature{params: count(t.Params), results: count(t.Results)}
}

// goMethod is a method with the file that declares it.
type goMethod struct {
	sig  signature
	path string
}

// goPkg is a directory's Go files together.
type goPkg struct {
	dir         string
	decls       map[string][]string // package-level name -> files
	methodFiles map[string][]string // method name -> files
	types       map[string]map[string]goMethod
	ifaces      map[string]*goIface
	embeds      map[string][]string
}

// goPackages links a Go file to the files of its package that declare what it
// uses, and to the implementations of the interfaces it calls. An interface is
// met by its methods, as the language has it: no line says so. Of an imported
// package, which is linked whole, the files that declare what is used go first.
func (l *linker) goPackages() {
	pkgs := map[string]*goPkg{}
	for i := range l.kept {
		f := &l.kept[i]
		g := f.links.golang
		if g == nil {
			continue
		}
		p := pkgs[dir(f.Path)]
		if p == nil {
			p = &goPkg{dir: dir(f.Path), decls: map[string][]string{}, methodFiles: map[string][]string{},
				types: map[string]map[string]goMethod{}, ifaces: map[string]*goIface{}, embeds: map[string][]string{}}
			pkgs[p.dir] = p
		}
		for _, n := range g.top {
			p.decls[n] = append(p.decls[n], f.Path)
		}
		for recv, ms := range g.methods {
			if p.types[recv] == nil {
				p.types[recv] = map[string]goMethod{}
			}
			for n, sig := range ms {
				p.types[recv][n] = goMethod{sig, f.Path}
				if !slices.Contains(p.methodFiles[n], f.Path) {
					p.methodFiles[n] = append(p.methodFiles[n], f.Path)
				}
			}
		}
		for n, it := range g.ifaces {
			p.ifaces[n] = it
		}
		for n, e := range g.embeds {
			p.embeds[n] = append(p.embeds[n], e...)
		}
	}
	if len(pkgs) == 0 {
		return
	}
	impls := newGoImpls(pkgs, l.ix)
	for i := range l.kept {
		f := &l.kept[i]
		g := f.links.golang
		if g == nil {
			continue
		}
		own := pkgs[dir(f.Path)]
		for n := range g.idents {
			l.add(f, own.decls[n], true)
		}
		l.addMethods(f, own)
		l.addImplementations(f, own, impls)
		for _, imp := range f.imports {
			d, ok := l.ix.goDir(imp.spec)
			p := pkgs[d]
			if !ok || p == nil || p == own {
				continue
			}
			for n := range g.pkgRefs[imp.spec] {
				l.add(f, p.decls[n], true)
			}
			l.addMethods(f, p)
			l.addImplementations(f, p, impls)
		}
	}
}

func (l *linker) addMethods(f *facts, p *goPkg) {
	for n := range f.links.golang.selects {
		if at := p.methodFiles[n]; len(at) <= maxMethodFiles {
			l.add(f, at, true)
		}
	}
}

// addImplementations links f to the methods behind those it calls on the
// interfaces of p.
func (l *linker) addImplementations(f *facts, p *goPkg, impls *goImpls) {
	for name := range p.ifaces {
		var at []string
		for _, ms := range impls.of(p, name) {
			for n := range impls.methods(p, name) {
				if f.links.golang.selects[n] {
					at = append(at, ms[n].path)
				}
			}
		}
		l.add(f, l.bound(at), true)
	}
}

// goImpls finds the types that meet an interface, each once.
type goImpls struct {
	pkgs map[string]*goPkg
	ix   *index
	// byMethod are the types having a method, embedded ones included.
	byMethod map[string][]goType
	found    map[typeDecl][]map[string]goMethod
	sets     map[typeDecl]map[string]signature
}

type goType struct {
	dir     string
	methods map[string]goMethod
}

func newGoImpls(pkgs map[string]*goPkg, ix *index) *goImpls {
	im := &goImpls{pkgs: pkgs, ix: ix, byMethod: map[string][]goType{},
		found: map[typeDecl][]map[string]goMethod{}, sets: map[typeDecl]map[string]signature{}}
	for _, p := range pkgs {
		names := map[string]bool{}
		for n := range p.types {
			names[n] = true
		}
		for n := range p.embeds {
			names[n] = true
		}
		for n := range names {
			t := goType{dir: p.dir, methods: map[string]goMethod{}}
			p.collect(n, t.methods, map[string]bool{})
			for m := range t.methods {
				im.byMethod[m] = append(im.byMethod[m], t)
			}
		}
	}
	return im
}

// collect adds the methods of type name to out, its own before those of the
// types it embeds.
func (p *goPkg) collect(name string, out map[string]goMethod, seen map[string]bool) {
	if seen[name] {
		return
	}
	seen[name] = true
	for n, m := range p.types[name] {
		if _, ok := out[n]; !ok {
			out[n] = m
		}
	}
	for _, e := range p.embeds[name] {
		p.collect(e, out, seen)
	}
}

// methods is the method set of p's interface name, without those of an embedded
// interface that is not in the repository.
func (im *goImpls) methods(p *goPkg, name string) map[string]signature {
	k := typeDecl{p.dir, name}
	if s, ok := im.sets[k]; ok {
		return s
	}
	out := map[string]signature{}
	im.sets[k] = out // set before the embeds: a cycle ends here
	it := p.ifaces[name]
	if it == nil {
		return out
	}
	for n, sig := range it.methods {
		out[n] = sig
	}
	for _, e := range it.embeds {
		q := p
		if e.spec != "" {
			d, ok := im.ix.goDir(e.spec)
			if q = im.pkgs[d]; !ok || q == nil {
				continue
			}
		}
		for n, sig := range im.methods(q, e.name) {
			out[n] = sig
		}
	}
	return out
}

// of are the method sets of the types that meet p's interface name: those of
// its own module when it has any, else those of every module.
func (im *goImpls) of(p *goPkg, name string) []map[string]goMethod {
	k := typeDecl{p.dir, name}
	if f, ok := im.found[k]; ok {
		return f
	}
	want := im.methods(p, name)
	var cands []goType
	first := true
	for n := range want {
		if c := im.byMethod[n]; first || len(c) < len(cands) {
			cands, first = c, false
		}
	}
	var near, all []map[string]goMethod
	for _, t := range cands {
		meets := true
		for n, sig := range want {
			if m, ok := t.methods[n]; !ok || m.sig != sig {
				meets = false
				break
			}
		}
		if !meets {
			continue
		}
		all = append(all, t.methods)
		if im.ix.goModOf(t.dir) == im.ix.goModOf(p.dir) {
			near = append(near, t.methods)
		}
	}
	if len(near) > 0 {
		all = near
	}
	im.found[k] = all
	return all
}

// goDir is the directory an import path names, under the go.mod whose module
// path is the longest prefix of it.
func (ix *index) goDir(spec string) (string, bool) {
	for _, m := range ix.goMods {
		if rel, ok := strings.CutPrefix(spec, m.module); ok && (rel == "" || rel[0] == '/') {
			return path.Join(m.dir, strings.TrimPrefix(rel, "/")), true
		}
	}
	return "", false
}

// goModOf is the module path of the nearest go.mod at or above d, "" for none.
func (ix *index) goModOf(d string) string {
	best, module := -1, ""
	for _, m := range ix.goMods {
		if (m.dir == "" || d == m.dir || strings.HasPrefix(d, m.dir+"/")) && len(m.dir) > best {
			best, module = len(m.dir), m.module
		}
	}
	return module
}
