// Package files decides which files of a tree are scanned, in which order,
// under which ecosystem, and which neighbours a model call may ask for. Pure
// logic over a Source: no model, no database, no git process of its own.
package files

import (
	"path"
	"strings"

	"github.com/trick77/maloney/internal/gitrepo"
)

// MaxFileSize is the largest file scanned; bigger ones are skipped unread.
const MaxFileSize = 1 << 20

// Skip reasons. Fixed strings: the caller stores counts per reason.
const (
	ReasonNotRegular = "not_regular" // symlink or submodule
	ReasonBuildDir   = "build_dir"   // build output, dependencies, IDE or tool state
	ReasonTest       = "test"        // test code, fixtures, mocks, stories
	ReasonLockfile   = "lockfile"
	ReasonGenerated  = "generated"
	ReasonBinary     = "binary" // binary or media, by extension or by a NUL byte
	ReasonDocs       = "docs"
	ReasonUnknown    = "unknown_type"
	ReasonEmpty      = "empty"
	ReasonTooLarge   = "too_large"
	ReasonUnreadable = "unreadable" // Read failed while ordering
)

// buildDirs are directory names whose whole subtree is skipped, at any depth:
// no hand-written package is called that. Compared lowercased.
var buildDirs = map[string]bool{
	"node_modules": true, "bower_components": true, "jspm_packages": true,
	".venv": true, "venv": true, "__pycache__": true,
	"site-packages": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true,
	".gradle": true, ".idea": true, ".vscode-test": true, ".nyc_output": true,
	".next": true, ".nuxt": true, ".angular": true, ".svelte-kit": true,
	".yarn": true, ".cache": true, ".parcel-cache": true, ".terraform": true,
	"storybook-static": true,
}

// outputDirs are build output and dependency directories whose names
// hand-written packages use too (com/acme/coverage, internal/build). Their
// subtree is skipped only where a build tool puts them: at the repository
// root, or beside a build manifest (Layout). Compared lowercased.
var outputDirs = map[string]bool{
	"dist": true, "build": true, "target": true, "out": true, "vendor": true, "coverage": true,
}

// manifestNames are build manifests by exact basename: the directory holding
// one is a module root, where Maven, Gradle, npm, Go, pip, Composer and Cargo
// write their output and dependencies.
var manifestNames = setOf(
	"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
	"package.json", "angular.json", "go.mod", "pyproject.toml", "setup.py", "setup.cfg",
	"composer.json", "Cargo.toml",
)

// Test code is never scanned: nothing outside reaches it, it inflates large
// repositories, and its hardcoded passwords and deliberately unsafe fixtures
// are false positives.

// testDirs are directory names whose whole subtree is test code, at any
// depth: Jest's __tests__, __mocks__ and __snapshots__, Go's testdata (the go
// tool ignores it wherever it sits). Compared lowercased.
var testDirs = map[string]bool{
	"__tests__": true, "__mocks__": true, "__snapshots__": true, "testdata": true,
}

// sourceSetTestDirs are Maven and Gradle source sets of test code, under
// src/. The pair is unambiguous at any depth. Compared lowercased.
var sourceSetTestDirs = map[string]bool{
	"test": true, "integrationtest": true, "testfixtures": true, "androidtest": true,
}

// rootTestDirs are test directories by convention (JUnit, pytest, Go, RSpec,
// Mocha) and end-to-end suites (Angular's e2e, Cypress, Playwright), whose
// names production packages use too: com/acme/test, a Django app's mocks, an
// api/fixtures package, internal/e2e for end-to-end encryption, a service
// driving Playwright. Their subtree is skipped only at the repository root or
// beside a build manifest (Layout), where those tools put it; nested deeper,
// the file-name rules still catch the tests in them. Compared lowercased.
var rootTestDirs = map[string]bool{
	"test": true, "tests": true, "spec": true, "fixtures": true, "mocks": true,
	"e2e": true, "cypress": true, "playwright": true,
}

// testSuffixes are lowercased basename suffixes of test files: Go, the
// Jest/Vitest/Jasmine/Karma spec and test files, Cypress component tests,
// Storybook stories, Python, RSpec and Minitest.
var testSuffixes = []string{
	"_test.go",
	".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx",
	".test.ts", ".test.tsx", ".test.js", ".test.jsx",
	".cy.ts", ".cy.js",
	".stories.ts", ".stories.tsx", ".stories.js", ".stories.jsx",
	"_test.py",
	"_spec.rb", "_test.rb",
}

// testClassSuffixes are the class-name suffixes of JUnit, PHPUnit and xUnit
// test files, by extension. Case-sensitive: the suffix starts a new CamelCase
// word, so OrderServiceTest.java is a test and Contest.java is not.
var testClassSuffixes = map[string][]string{
	".java": {"Test", "Tests", "IT", "TestCase"},
	".kt":   {"Test", "Tests", "IT", "TestCase"},
	".php":  {"Test"},
	".cs":   {"Test", "Tests"},
}

// isTest reports test code by its path: the directory rules, then the file
// name.
func (l Layout) isTest(dirs []string, base, lowerBase string) bool {
	for i, d := range dirs {
		ld := strings.ToLower(d)
		if testDirs[ld] || rootTestDirs[ld] && l.atRoot(dirs, i) ||
			sourceSetTestDirs[ld] && i > 0 && strings.EqualFold(dirs[i-1], "src") {
			return true
		}
	}
	if hasAnySuffix(lowerBase, testSuffixes) || lowerBase == "conftest.py" ||
		strings.HasPrefix(lowerBase, "test_") && strings.HasSuffix(lowerBase, ".py") {
		return true
	}
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for _, suf := range testClassSuffixes[ext] {
		s, ok := strings.CutSuffix(stem, suf)
		if !ok || s == "" {
			continue
		}
		// Test, Tests and TestCase are words of their own after anything
		// (HTTPTest); IT needs a lowercase letter or a digit before it:
		// LatestIT is a test, AUDIT is not.
		if c := s[len(s)-1]; suf != "IT" || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return true
		}
	}
	return false
}

// Layout is what Classify needs of the whole tree: the directories holding a
// build manifest. The zero value knows none, so only the root's output and
// test directories are skipped.
type Layout struct {
	modules map[string]bool // slash-joined directory, "" for the root
}

// NewLayout finds the module roots among a tree's entries.
func NewLayout(entries []gitrepo.Entry) Layout {
	l := Layout{modules: map[string]bool{}}
	for _, e := range entries {
		dirs, base := splitPath(e.Path)
		if manifestNames[base] {
			l.modules[strings.Join(dirs, "/")] = true
		}
	}
	return l
}

// atRoot reports whether dirs[i] sits at the root or in a module root, where
// build tools put their output and test runners their suites.
func (l Layout) atRoot(dirs []string, i int) bool {
	return i == 0 || l.modules[strings.Join(dirs[:i], "/")]
}

// lockfiles are matched by exact basename: file names are case-sensitive.
var lockfiles = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "bun.lockb": true, "bun.lock": true,
	"go.sum": true, "go.work.sum": true,
	"poetry.lock": true, "Pipfile.lock": true, "uv.lock": true, "pdm.lock": true,
	"gradle.lockfile": true, "Cargo.lock": true, "composer.lock": true, "Gemfile.lock": true,
}

// generatedDirs mark generated sources: OpenAPI and GraphQL clients, protobuf
// and annotation processor output. Compared lowercased.
var generatedDirs = map[string]bool{
	"generated": true, "__generated__": true, "generated-sources": true,
	"generated-test-sources": true, ".openapi-generator": true,
}

// generatedSuffixes are lowercased basename suffixes of generated files that
// share an extension with hand-written code.
var generatedSuffixes = []string{
	".pb.go", "_pb2.py", "_pb2_grpc.py", "_gen.go", "_generated.go",
	".min.js", ".min.css", ".min.mjs", ".map",
	".bundle.js", ".chunk.js",
}

// generatedNames are wrapper scripts checked in by build tools.
var generatedNames = map[string]bool{"gradlew": true, "gradlew.bat": true, "mvnw": true, "mvnw.cmd": true}

var binaryExts = setOf(
	".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp", ".avif", ".tif", ".tiff", ".psd",
	".mp3", ".mp4", ".wav", ".ogg", ".avi", ".mov", ".mkv", ".webm", ".flac",
	".ttf", ".otf", ".woff", ".woff2", ".eot",
	".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods",
	".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".ear",
	".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".pyo", ".o", ".a", ".wasm",
	".db", ".sqlite", ".sqlite3", ".jks", ".keystore", ".p12", ".pfx", ".der",
)

var docExts = setOf(".md", ".markdown", ".rst", ".txt", ".adoc", ".asciidoc")

// docNames are prose files without an extension, or whose extension says
// nothing (LICENSE.txt is caught by .txt).
var docNames = setOf("license", "licence", "copying", "notice", "authors", "changelog", "contributors")

// sourceExts are scanned by extension. Compared lowercased.
var sourceExts = setOf(
	// code of the six ecosystems
	".java", ".kt", ".kts", ".groovy", ".gradle", ".go",
	".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py",
	// templates: Angular, JSP, FreeMarker, Velocity, Jinja/Django, Thymeleaf
	".html", ".htm", ".jsp", ".jspx", ".jspf", ".ftl", ".ftlh", ".vm", ".j2", ".jinja", ".jinja2",
	// SQL, shell
	".sql", ".sh", ".bash", ".zsh", ".ps1",
	// config
	".json", ".yaml", ".yml", ".toml", ".properties", ".xml", ".ini", ".cfg", ".conf",
	".env", ".tf", ".tfvars", ".pem", ".key",
)

// configNames are scanned by exact basename.
var configNames = setOf(
	"Dockerfile", "Containerfile", "Jenkinsfile", "Makefile", "Procfile",
	"go.mod", "go.work", ".npmrc", ".yarnrc", ".pypirc", ".htaccess", ".htpasswd",
	"Pipfile", "constraints.txt",
)

// configDirs hold extensionless proxy configs (sites-available/default).
var configDirs = map[string]bool{"nginx": true, "conf.d": true, "sites-available": true, "sites-enabled": true, "httpd": true}

// Classify decides whether an entry is scanned, by its path, mode and size,
// and the tree's module roots (NewLayout, built from the same tree). It
// returns "" for a scanned file, else the skip reason. The checks run in a
// fixed order, so overlapping rules (package-lock.json is .json,
// dist/logo.png is both) always give the same reason: not regular, build
// directory, test, lockfile, generated, binary, docs, unknown type, empty, too
// large. Test comes before the type checks so test files of types the scan
// does not read (.rb, .php, .cs) count as test too.
func Classify(e gitrepo.Entry, l Layout) string {
	if !e.Regular() {
		return ReasonNotRegular
	}
	p := e.Path
	dirs, base := splitPath(p)
	lowerBase := strings.ToLower(base)
	ext := path.Ext(lowerBase)
	for i, d := range dirs {
		ld := strings.ToLower(d)
		if buildDirs[ld] || outputDirs[ld] && l.atRoot(dirs, i) {
			return ReasonBuildDir
		}
	}
	if l.isTest(dirs, base, lowerBase) {
		return ReasonTest
	}
	if lockfiles[base] || ext == ".lock" {
		return ReasonLockfile
	}
	if generatedNames[lowerBase] || hasAnySuffix(lowerBase, generatedSuffixes) || strings.Contains(lowerBase, ".gen.") ||
		strings.Contains(lowerBase, ".generated.") || strings.HasPrefix(lowerBase, "zz_generated") {
		return ReasonGenerated
	}
	for _, d := range dirs {
		if generatedDirs[strings.ToLower(d)] {
			return ReasonGenerated
		}
	}
	if binaryExts[ext] {
		return ReasonBinary
	}
	if !scannedType(dirs, base, lowerBase, ext) {
		if docExts[ext] || docNames[strings.TrimSuffix(lowerBase, ext)] {
			return ReasonDocs
		}
		return ReasonUnknown
	}
	if inDocs(dirs) && (ext == ".html" || ext == ".htm") {
		return ReasonDocs
	}
	if e.Size == 0 {
		return ReasonEmpty
	}
	if e.Size > MaxFileSize {
		return ReasonTooLarge
	}
	return ""
}

// scannedType reports whether a name is a type the scan reads.
func scannedType(dirs []string, base, lowerBase, ext string) bool {
	switch {
	case configNames[base]:
		return true
	case strings.HasPrefix(base, "Dockerfile.") || strings.HasPrefix(base, "Containerfile.") ||
		strings.HasSuffix(lowerBase, ".dockerfile") || strings.HasSuffix(lowerBase, ".containerfile"):
		return true
	case lowerBase == ".env" || strings.HasPrefix(lowerBase, ".env."):
		return true
	case strings.HasPrefix(lowerBase, "requirements") && ext == ".txt":
		return true
	case ext == "" && len(dirs) > 0 && configDirs[strings.ToLower(dirs[len(dirs)-1])]:
		return true
	}
	return sourceExts[ext]
}

// inDocs reports a path under a top-level docs/ or doc/ directory.
func inDocs(dirs []string) bool {
	if len(dirs) == 0 {
		return false
	}
	d := strings.ToLower(dirs[0])
	return d == "docs" || d == "doc"
}

// splitPath cuts a slash-separated path into its directories and basename.
func splitPath(p string) (dirs []string, base string) {
	parts := strings.Split(p, "/")
	return parts[:len(parts)-1], parts[len(parts)-1]
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}

func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}
