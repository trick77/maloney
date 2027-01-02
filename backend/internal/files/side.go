package files

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/trick77/maloney/internal/gitrepo"
)

// side is where a file's code runs. In doubt server: a server file taken for
// the client's may never be read, the other way round costs tokens only.
type side int

const (
	serverSide side = iota
	clientSide
	// toolSide is build and dev tooling of a client module: always read, but
	// no backend.
	toolSide
)

// module is what the nearest package.json says about the code below it.
type module struct {
	angular, react bool
	// server: a server framework stands beside them, as in an Nx workspace.
	server bool
	// rendered: the framework's own components run on a server too (Angular
	// SSR, Next.js).
	rendered bool
}

// client reports whether everything below the package.json runs in a browser.
func (m module) client() bool { return (m.angular || m.react) && !m.server && !m.rendered }

// ecosystem is the one of a client module's files that name no framework.
func (m module) ecosystem() Ecosystem {
	if m.angular {
		return Angular
	}
	return React
}

// renderedPackages run a client framework's components on a server.
var renderedPackages = setOf(
	"next", "gatsby", "astro", "@angular/ssr", "@angular/platform-server", "@nguniversal/express-engine",
	"@tanstack/react-start", "@react-router/node", "@react-router/serve",
)

// serverPackages are server frameworks, serverless runtimes and Electron, whose
// main process is no browser.
var serverPackages = setOf(
	"express", "fastify", "koa", "hono", "restify", "connect", "polka", "electron", "ws", "socket.io",
	"@apollo/server", "apollo-server", "graphql-yoga", "@trpc/server", "json-server",
	"firebase-functions", "@azure/functions", "aws-lambda", "@types/aws-lambda", "serverless",
)

// serverScopes are npm scopes of server frameworks.
var serverScopes = []string{"@nestjs/", "@hapi/", "@fastify/", "@koa/", "@hono/"}

func isServerPackage(name string) bool {
	if serverPackages[name] {
		return true
	}
	for _, s := range serverScopes {
		if strings.HasPrefix(name, s) {
			return true
		}
	}
	return false
}

// parseModule reads a package.json. ok is false for one that names no
// dependency at all, such as a library's secondary entry point: the one above
// it decides. One that does not parse is a module of no known framework.
func parseModule(body []byte) (m module, ok bool) {
	var raw struct {
		Dependencies     map[string]any `json:"dependencies"`
		DevDependencies  map[string]any `json:"devDependencies"`
		PeerDependencies map[string]any `json:"peerDependencies"`
	}
	if json.Unmarshal(body, &raw) != nil {
		return module{}, true
	}
	for _, deps := range []map[string]any{raw.Dependencies, raw.DevDependencies, raw.PeerDependencies} {
		for name := range deps {
			ok = true
			switch {
			case name == "@angular/core":
				m.angular = true
			case name == "react" || name == "react-dom":
				m.react = true
			case renderedPackages[name] || strings.HasPrefix(name, "@remix-run/"):
				m.rendered = true
			case isServerPackage(name):
				m.server = true
			}
		}
	}
	return m, ok
}

// modules are the tree's package.json files by directory, "" for the root.
type modules map[string]module

// readModules reads them before the files are ordered: app.ts sorts before the
// package.json beside it. One that cannot be read is left to Order, which
// reads it again and knows what the error means.
func readModules(ctx context.Context, src Source, entries []gitrepo.Entry, layout Layout) modules {
	ms := modules{}
	for _, e := range entries {
		if path.Base(e.Path) != "package.json" || Classify(e, layout) != "" {
			continue
		}
		body, err := src.Read(ctx, e.Path, MaxFileSize)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, gitrepo.ErrReaderBroken) {
				return ms
			}
			ms[dir(e.Path)] = module{}
			continue
		}
		if m, ok := parseModule(body); ok {
			ms[dir(e.Path)] = m
		}
	}
	return ms
}

// of is the module p belongs to and its directory: the nearest one above p.
func (ms modules) of(p string) (module, string) {
	for d := dir(p); ; d = dir(d) {
		if m, ok := ms[d]; ok || d == "" {
			return m, d
		}
	}
}

// nodeBuiltins are modules only Node has.
var nodeBuiltins = setOf(
	"fs", "fs/promises", "http", "https", "http2", "net", "tls", "dgram", "child_process", "cluster",
	"worker_threads", "vm", "os", "path",
)

// toolName is a tool's configuration written as code: vite.config.ts,
// karma.conf.js.
var toolName = regexp.MustCompile(`\.conf(?:ig)?\.[cm]?[jt]s$`)

// sideOf decides where the file p of ecosystem eco runs, and the ecosystem it
// is scanned under. Only JavaScript, TypeScript, HTML and JSON can be client
// code; everything else, YAML, .env and proxy configuration included, is not.
func (ms modules) sideOf(p string, eco Ecosystem, body []byte) (side, Ecosystem) {
	ext := strings.ToLower(path.Ext(p))
	script := jsExts[ext] || ext == ".tsx" || ext == ".jsx"
	if !script && ext != ".html" && ext != ".htm" && ext != ".json" {
		return serverSide, eco
	}
	m, root := ms.of(p)
	node, angular, server := false, false, false
	if script {
		for _, s := range jsSpecifier.FindAllSubmatch(body, -1) {
			name := string(s[1])
			switch {
			case strings.HasPrefix(name, "node:") || nodeBuiltins[name]:
				node = true
			case strings.HasPrefix(name, "@angular/"):
				angular = true
			case isServerPackage(name):
				server = true
			}
		}
	}
	switch {
	case m.client():
		switch {
		case script && (node || server || toolName.MatchString(p)):
			return toolSide, eco
		case ext == ".json" && (dir(p) == root || path.Base(p) == "package.json"):
			return toolSide, eco // package.json, angular.json, tsconfig.json
		case script && eco == TSJS:
			return clientSide, m.ecosystem()
		}
		return clientSide, eco
	case m.angular && m.server && !m.rendered:
		if angular && !node && !server || strings.HasSuffix(strings.ToLower(p), ".component.html") {
			return clientSide, Angular
		}
	}
	return serverSide, eco
}

// buildScriptExts are JVM build scripts, which a user interface's repository
// has too.
var buildScriptExts = setOf(".gradle", ".kts", ".groovy")

// backend reports whether a file is code of a backend: not a client's, not its
// tooling, not configuration, not a build script.
func backend(f File, s side) bool {
	return s == serverSide && f.Ecosystem != Other && !buildScriptExts[strings.ToLower(path.Ext(f.Path))]
}
