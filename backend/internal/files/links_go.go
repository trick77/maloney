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
	embeds  map[string][]goType        // struct -> embedded types
	idents  map[string]bool            // unqualified identifiers used
	pkgRefs map[string]map[string]bool // import path -> names used from it
	selects map[string]bool            // fields and methods selected on a value
}

type goIface struct {
	methods map[string]signature
	embeds  []goType
}

// goType names a type; spec is the import path of its package, "" for the same
// one.
type goType struct{ spec, name string }

var goMajor = regexp.MustCompile(`^v\d+$`)

// parseGo reads a file as far as it parses: a syntax error leaves the rest out.
func parseGo(body []byte) *goFacts {
	f, _ := parser.ParseFile(token.NewFileSet(), "", body, parser.SkipObjectResolution)
	g := &goFacts{
		methods: map[string]map[string]signature{}, ifaces: map[string]*goIface{}, embeds: map[string][]goType{},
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
		if goMajor.MatchString(name) && imp.Name == nil {
			// A major version names the package above it, an API version its
			// own: the path does not tell which.
			if up := path.Base(path.Dir(spec)); imports[up] == "" {
				imports[up] = spec
			}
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
				// Every file may have an init, and every command a main.
				if d.Name.Name != "init" && d.Name.Name != "main" {
					g.top = append(g.top, d.Name.Name)
				}
			} else if len(d.Recv.List) > 0 {
				if recv := typeOf(d.Recv.List[0].Type, nil).name; recv != "" {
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
						if n.Name != "_" {
							g.top = append(g.top, n.Name)
						}
					}
				case *ast.TypeSpec:
					g.top = append(g.top, s.Name.Name)
					g.addType(s, imports)
				}
			}
		}
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			local := boundIn(d)
			if d.Recv != nil {
				g.uses(d.Recv, imports, nil)
			}
			g.uses(d.Type, imports, nil)
			if d.Body != nil {
				g.uses(d.Body, imports, local)
			}
		case *ast.GenDecl:
			if d.Tok != token.IMPORT {
				g.uses(d, imports, nil)
			}
		}
	}
	return g
}

// boundIn are the names a function binds itself, its parameters' included: a
// local config is not the package's.
func boundIn(d *ast.FuncDecl) map[string]bool {
	out := map[string]bool{}
	bind := func(e ast.Expr) {
		if id, ok := e.(*ast.Ident); ok {
			out[id.Name] = true
		}
	}
	ast.Inspect(d, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.StructType, *ast.InterfaceType:
			return false // their names bind nothing
		case *ast.Field:
			for _, id := range n.Names {
				bind(id)
			}
		case *ast.ValueSpec:
			for _, id := range n.Names {
				bind(id)
			}
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				for _, e := range n.Lhs {
					bind(e)
				}
			}
		case *ast.RangeStmt:
			if n.Tok == token.DEFINE {
				bind(n.Key)
				bind(n.Value)
			}
		}
		return true
	})
	return out
}

// uses records the names n uses but for those in local. A name that declares
// something, a field's name and a literal's key are no use; what stands left of
// a selector is walked by itself, the name right of it being no identifier of
// the package.
func (g *goFacts) uses(n ast.Node, imports map[string]string, local map[string]bool) {
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Field:
			if n.Type != nil {
				g.uses(n.Type, imports, local)
			}
			return false
		case *ast.TypeSpec:
			if n.TypeParams != nil {
				g.uses(n.TypeParams, imports, local)
			}
			g.uses(n.Type, imports, local)
			return false
		case *ast.ValueSpec:
			if n.Type != nil {
				g.uses(n.Type, imports, local)
			}
			for _, v := range n.Values {
				g.uses(v, imports, local)
			}
			return false
		case *ast.KeyValueExpr:
			if _, ok := n.Key.(*ast.Ident); !ok {
				g.uses(n.Key, imports, local)
			}
			g.uses(n.Value, imports, local)
			return false
		case *ast.Ident:
			if !local[n.Name] {
				g.idents[n.Name] = true
			}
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
			g.uses(n.X, imports, local)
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
			default:
				if e := typeOf(mt, imports); e.name != "" {
					i.embeds = append(i.embeds, e)
				}
			}
		}
		g.ifaces[s.Name.Name] = i
	case *ast.StructType:
		for _, f := range t.Fields.List {
			if len(f.Names) == 0 {
				if e := typeOf(f.Type, imports); e.name != "" {
					g.embeds[s.Name.Name] = append(g.embeds[s.Name.Name], e)
				}
			}
		}
	}
}

// typeOf is the named type behind a pointer or type arguments, without a name
// for any other.
func typeOf(e ast.Expr, imports map[string]string) goType {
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
			return goType{name: t.Name}
		case *ast.SelectorExpr:
			if x, ok := t.X.(*ast.Ident); ok && imports[x.Name] != "" {
				return goType{spec: imports[x.Name], name: t.Sel.Name}
			}
			return goType{}
		default:
			return goType{}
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

// goMethod is a method with the files that declare it.
type goMethod struct {
	sig   signature
	paths []string
}

// goPkg is a directory's Go files together.
type goPkg struct {
	dir         string
	decls       map[string][]string // package-level name -> files
	methodFiles map[string][]string // method name -> files
	types       map[string]map[string]goMethod
	ifaces      map[string]*goIface
	embeds      map[string][]goType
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
				types: map[string]map[string]goMethod{}, ifaces: map[string]*goIface{}, embeds: map[string][]goType{}}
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
				// Once per build-tagged file that declares it.
				p.types[recv][n] = goMethod{sig, append(p.types[recv][n].paths, f.Path)}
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
	impls, named := newGoImpls(pkgs, l.ix), l.namedInterfaces(pkgs)
	for i := range l.kept {
		f := &l.kept[i]
		g := f.links.golang
		if g == nil {
			continue
		}
		if l.ctx.Err() != nil {
			return
		}
		own := pkgs[dir(f.Path)]
		var near []string // the files declaring what f uses
		for n := range g.idents {
			near = append(near, own.decls[n]...)
		}
		l.addMethods(f, own)
		for _, imp := range f.imports {
			d, ok := l.ix.goDir(imp.spec)
			p := pkgs[d]
			if !ok || p == nil || p == own {
				continue
			}
			for n := range g.pkgRefs[imp.spec] {
				near = append(near, p.decls[n]...)
			}
			l.addMethods(f, p)
		}
		slices.Sort(near)
		near = slices.Compact(near)
		l.add(f, near, true)
		l.addImplementations(f, near, named, impls)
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
// interfaces that it, or a file declaring what it uses, names: a handler's
// struct and its interface fields often stand in another file than its methods.
func (l *linker) addImplementations(f *facts, near []string, named map[string][]typeDecl, impls *goImpls) {
	seen := map[typeDecl]bool{}
	for _, r := range append([]string{f.Path}, near...) {
		for _, k := range named[r] {
			if seen[k] {
				continue
			}
			seen[k] = true
			p := impls.pkgs[k.path]
			var at []string
			for n := range impls.methods(p, k.name) {
				if f.links.golang.selects[n] {
					at = append(at, impls.files(l, p, k.name, n)...)
				}
			}
			l.add(f, l.bound(at), true)
		}
	}
}

// namedInterfaces are, per Go file, the interfaces of the repository it names,
// each by the directory that declares it.
func (l *linker) namedInterfaces(pkgs map[string]*goPkg) map[string][]typeDecl {
	out := map[string][]typeDecl{}
	for _, f := range l.kept {
		g := f.links.golang
		if g == nil {
			continue
		}
		note := func(p *goPkg, names map[string]bool) {
			for n := range names {
				if p.ifaces[n] != nil {
					out[f.Path] = append(out[f.Path], typeDecl{p.dir, n})
				}
			}
		}
		own := pkgs[dir(f.Path)]
		note(own, g.idents)
		for n := range g.ifaces {
			if !g.idents[n] {
				out[f.Path] = append(out[f.Path], typeDecl{own.dir, n})
			}
		}
		for spec, names := range g.pkgRefs {
			if d, ok := l.ix.goDir(spec); ok && pkgs[d] != nil {
				note(pkgs[d], names)
			}
		}
	}
	return out
}

// goImpls finds the types that meet an interface, each once.
type goImpls struct {
	pkgs map[string]*goPkg
	ix   *index
	// byMethod are the types having a method, embedded ones included.
	byMethod map[string][]methodSet
	found    map[typeDecl][]map[string]goMethod
	sets     map[typeDecl]map[string]signature
	behind   map[goCall][]string
}

// methodSet is what a type of a module has.
type methodSet struct {
	module  string
	methods map[string]goMethod
}

// goCall is a method called on an interface.
type goCall struct {
	iface  typeDecl
	method string
}

func newGoImpls(pkgs map[string]*goPkg, ix *index) *goImpls {
	im := &goImpls{pkgs: pkgs, ix: ix, byMethod: map[string][]methodSet{}, behind: map[goCall][]string{},
		found: map[typeDecl][]map[string]goMethod{}, sets: map[typeDecl]map[string]signature{}}
	for _, p := range pkgs {
		module := ix.goModOf(p.dir)
		names := map[string]bool{}
		for n := range p.types {
			names[n] = true
		}
		for n := range p.embeds {
			names[n] = true
		}
		for n := range names {
			t := methodSet{module: module, methods: map[string]goMethod{}}
			im.collect(p, n, t.methods, map[typeDecl]bool{}, 0)
			for m := range t.methods {
				im.byMethod[m] = append(im.byMethod[m], t)
			}
		}
	}
	return im
}

// maxEmbedded bounds how deep embedded types are followed.
const maxEmbedded = 8

// collect adds the methods of p's type name to out, its own before those of
// what it embeds. Those of an embedded interface have no file: who embeds one
// to override a method of it still meets the interface.
func (im *goImpls) collect(p *goPkg, name string, out map[string]goMethod, seen map[typeDecl]bool, depth int) {
	k := typeDecl{p.dir, name}
	if seen[k] || depth > maxEmbedded {
		return
	}
	seen[k] = true
	for n, m := range p.types[name] {
		if _, ok := out[n]; !ok {
			out[n] = m
		}
	}
	for n, sig := range im.methods(p, name) {
		if _, ok := out[n]; !ok {
			out[n] = goMethod{sig: sig}
		}
	}
	for _, e := range p.embeds[name] {
		if q := im.pkgOf(p, e); q != nil {
			im.collect(q, e.name, out, seen, depth+1)
		}
	}
}

// pkgOf is the package of what a type of p embeds, nil when it is not in the
// repository.
func (im *goImpls) pkgOf(p *goPkg, e goType) *goPkg {
	if e.spec == "" {
		return p
	}
	d, ok := im.ix.goDir(e.spec)
	if !ok {
		return nil
	}
	return im.pkgs[d]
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
		if q := im.pkgOf(p, e); q != nil {
			for n, sig := range im.methods(q, e.name) {
				out[n] = sig
			}
		}
	}
	return out
}

// of are the method sets of the types that meet p's interface name: those of
// its own module when it has any, else those of every module. One method that
// many types have, such as Close, tells nothing: none.
func (im *goImpls) of(p *goPkg, name string) []map[string]goMethod {
	k := typeDecl{p.dir, name}
	if f, ok := im.found[k]; ok {
		return f
	}
	want := im.methods(p, name)
	var cands []methodSet
	first := true
	for n := range want {
		if c := im.byMethod[n]; first || len(c) < len(cands) {
			cands, first = c, false
		}
	}
	module := im.ix.goModOf(p.dir)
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
		if t.module == module {
			near = append(near, t.methods)
		}
	}
	if len(near) > 0 {
		all = near
	}
	if len(want) == 1 && len(all) > maxImplementations {
		all = nil
	}
	im.found[k] = all
	return all
}

// files are the files behind method n of p's interface name, bounded: asked
// for by every file that calls it, so found once.
func (im *goImpls) files(l *linker, p *goPkg, name, n string) []string {
	k := goCall{typeDecl{p.dir, name}, n}
	if at, ok := im.behind[k]; ok {
		return at
	}
	var at []string
	for _, ms := range im.of(p, name) {
		at = append(at, ms[n].paths...)
	}
	at = l.bound(at)
	im.behind[k] = at
	return at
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
