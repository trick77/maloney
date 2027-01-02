package files

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Ecosystem selects the prompt block a file is scanned under.
type Ecosystem string

// The ecosystems. Other is config, SQL, shell and templates no ecosystem owns.
const (
	Java    Ecosystem = "java"
	Go      Ecosystem = "go"
	TSJS    Ecosystem = "tsjs" // server-side TypeScript/JavaScript: Express, Nest, Fastify, Koa
	Angular Ecosystem = "angular"
	React   Ecosystem = "react"
	Python  Ecosystem = "python"
	Other   Ecosystem = "other"
)

var javaExts = setOf(".java", ".kt", ".kts", ".groovy", ".gradle", ".jsp", ".jspx", ".jspf", ".ftl", ".ftlh", ".vm")

var jsExts = setOf(".ts", ".mts", ".cts", ".js", ".mjs", ".cjs")

var pythonExts = setOf(".py", ".j2", ".jinja", ".jinja2")

// angularSuffixes name Angular artifacts by convention. Nest shares some of
// them (.module.ts, .service.ts, .guard.ts, .pipe.ts), so a @nestjs import
// wins over the name.
var angularSuffixes = []string{
	".component.ts", ".module.ts", ".service.ts", ".guard.ts", ".directive.ts",
	".pipe.ts", ".resolver.ts", ".interceptor.ts",
}

// jsSpecifier captures module specifiers: import/export ... from, side-effect
// imports, require() and dynamic import().
var jsSpecifier = regexp.MustCompile(`(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"]([^'"\n]+)['"]`)

// jsxSyntax spots JSX in a .js file whose React import the new JSX transform
// made unnecessary.
var jsxSyntax = regexp.MustCompile(`className=|return\s*\(\s*<[A-Za-z]|=>\s*\(\s*<[A-Za-z]`)

// Template dialects of a plain .html file.
var (
	angularTemplate = regexp.MustCompile(`\*ng[A-Z]\w*=|\[\(ngModel\)\]|\[inner(?:HTML|Html)\]|\(click\)=|\[routerLink\]|@if\s*\(|@for\s*\(`)
	jinjaTemplate   = regexp.MustCompile(`\{%-?\s*(?:block|extends|if|for|include|load|csrf_token|autoescape|url|with)\b`)
	thymeleaf       = regexp.MustCompile(`xmlns:th=|\sth:[a-z]+=`)
)

// Detect returns a file's ecosystem: by its path first, then, for .ts/.js
// and plain .html, by a cheap sniff of its content.
func Detect(p string, content []byte) Ecosystem {
	base := strings.ToLower(path.Base(p))
	ext := path.Ext(base)
	switch {
	case ext == ".go":
		return Go
	case javaExts[ext]:
		return Java
	case pythonExts[ext]:
		return Python
	case ext == ".tsx" || ext == ".jsx":
		return React
	case strings.HasSuffix(base, ".component.html"):
		return Angular
	case ext == ".html" || ext == ".htm":
		return detectTemplate(content)
	case jsExts[ext]:
		return detectJS(base, ext, content)
	}
	return Other
}

func detectJS(base, ext string, content []byte) Ecosystem {
	angular, react, nest := false, false, false
	for _, m := range jsSpecifier.FindAllSubmatch(content, -1) {
		s := string(m[1])
		switch {
		case strings.HasPrefix(s, "@angular/"):
			angular = true
		case strings.HasPrefix(s, "@nestjs/"):
			nest = true
		case s == "react" || s == "react-dom" || s == "next" ||
			strings.HasPrefix(s, "react/") || strings.HasPrefix(s, "react-dom/") || strings.HasPrefix(s, "next/"):
			react = true
		}
	}
	switch {
	case angular:
		return Angular
	case nest:
		return TSJS
	case react:
		return React
	case hasAnySuffix(base, angularSuffixes):
		return Angular
	case ext != ".ts" && ext != ".mts" && ext != ".cts" && jsxSyntax.Match(content):
		return React
	}
	return TSJS
}

func detectTemplate(content []byte) Ecosystem {
	switch {
	case angularTemplate.Match(content):
		return Angular
	case thymeleaf.Match(content):
		return Java
	case jinjaTemplate.Match(content):
		return Python
	}
	return Other
}

// Ecosystems returns the sorted, deduplicated ecosystems of the given files.
// A path the plan does not hold is ignored.
func (p *Plan) Ecosystems(paths []string) []Ecosystem {
	out := []Ecosystem{}
	for _, q := range paths {
		if f, ok := p.File(q); ok && !slices.Contains(out, f.Ecosystem) {
			out = append(out, f.Ecosystem)
		}
	}
	slices.Sort(out)
	return out
}
