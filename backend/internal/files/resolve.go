package files

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
)

// MaxResolved bounds the paths Resolve returns.
const MaxResolved = 10

// Bounds on what Resolve reads of a model's request.
const (
	maxNames   = 32
	maxNameLen = 256
)

// Match tiers, best first.
const (
	tierExact = iota
	tierSuffix
	tierBasename
	tierSymbol
)

var lineSuffix = regexp.MustCompile(`(?::\d+(?:-\d+)?|#L\d+(?:-L?\d+)?|\(\))$`)

// Resolve maps the names a scan or judge call asks for ("UserRepository",
// "services/user.ts", "auth.middleware", "check_owner") to scanned paths,
// best first: an exact path, a path suffix, a basename with or without its
// extension, then a declared symbol. Within a tier, files imported by from
// come first, then files in from's directory, then the rest, by path. from
// itself is never returned. Names are untrusted: they are only compared with
// the tree's paths, never opened.
func (p *Plan) Resolve(names []string, from string) []string {
	type hit struct {
		path       string
		tier, near int
	}
	imported := map[string]bool{}
	if f, ok := p.File(from); ok {
		for _, q := range f.Imports {
			imported[q] = true
		}
	}
	best := map[string]hit{}
	add := func(q string, tier int) {
		if q == from {
			return
		}
		near := 2
		switch {
		case imported[q]:
			near = 0
		case dir(q) == dir(from):
			near = 1
		}
		if h, ok := best[q]; !ok || tier < h.tier || tier == h.tier && near < h.near {
			best[q] = hit{path: q, tier: tier, near: near}
		}
	}
	ix := p.ix
	for _, raw := range names[:min(len(names), maxNames)] {
		name, ok := cleanName(raw)
		if !ok {
			continue
		}
		if ix.paths[name] {
			add(name, tierExact)
		}
		if strings.Contains(name, "/") {
			// As given, and relative to from, as an import names it
			// ("../services/user.service"); the extension may be left off.
			for i, b := range []string{name, path.Join(dir(from), name)} {
				if b == ".." || strings.HasPrefix(b, "../") {
					continue
				}
				if i > 0 && ix.paths[b] {
					add(b, tierExact)
				}
				for _, q := range ix.suffix[b] {
					add(q, tierSuffix)
				}
				for _, q := range ix.extensionless(b) {
					add(q, tierSuffix)
				}
			}
			continue
		}
		for _, q := range ix.suffix[name] { // a basename with its extension
			add(q, tierBasename)
		}
		for _, q := range ix.stem[name] {
			add(q, tierBasename)
		}
		for _, s := range symbolParts(name) {
			for _, q := range ix.symbols[s] {
				add(q, tierSymbol)
			}
		}
	}
	hits := make([]hit, 0, len(best))
	for _, h := range best {
		hits = append(hits, h)
	}
	slices.SortFunc(hits, func(a, b hit) int {
		return cmp.Or(cmp.Compare(a.tier, b.tier), cmp.Compare(a.near, b.near), cmp.Compare(a.path, b.path))
	})
	out := make([]string, 0, min(len(hits), MaxResolved))
	for _, h := range hits[:min(len(hits), MaxResolved)] {
		out = append(out, h.path)
	}
	return out
}

// extensionless finds the files a path names without its extension
// ("services/user" is services/user.ts) or by its directory (an index.* or
// __init__.py inside it), at the end of a path.
func (ix *index) extensionless(b string) []string {
	ends := func(p string) bool { return p == b || strings.HasSuffix(p, "/"+b) }
	var out []string
	for _, q := range ix.stem[path.Base(b)] {
		if ends(strings.TrimSuffix(q, path.Ext(q))) {
			out = append(out, q)
		}
	}
	for _, s := range []string{"index", "__init__"} {
		for _, q := range ix.stem[s] {
			if ends(dir(q)) {
				out = append(out, q)
			}
		}
	}
	return out
}

// cleanName trims quoting, a leading "./" or "/", and a trailing line
// reference or "()" from a model-given name. A name with control characters
// or over the length cap is refused.
func cleanName(s string) (string, bool) {
	s = strings.Trim(strings.TrimSpace(s), "`'\"")
	if s == "" || len(s) > maxNameLen || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", false
	}
	s = lineSuffix.ReplaceAllString(s, "")
	for {
		t := strings.TrimPrefix(strings.TrimPrefix(s, "./"), "/")
		if t == s {
			break
		}
		s = t
	}
	s = path.Clean(s)
	return s, s != "." && s != ""
}

// symbolParts is the name and, for a qualified one (UserService.findById,
// Foo::bar, Foo#bar), each of its parts.
func symbolParts(name string) []string {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '.' || r == ':' || r == '#' })
	if len(parts) <= 1 {
		return []string{name}
	}
	return append([]string{name}, parts...)
}
