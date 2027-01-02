package files

import (
	"slices"
	"testing"
)

// A client file is read only when a pattern matches, so each spelling of a flaw
// the prompts ask for must.
func TestClientFlawsAreRead(t *testing.T) {
	for body, read := range map[string]bool{
		"el.innerHTML += location.hash;":                            true,
		"el['innerHTML'] = v;":                                      true,
		"$('#a').html(v);":                                          true,
		"@HostBinding('innerHTML') v = '';":                         true,
		"a.href = user.website;":                                    true,
		"private readonly apiKey: string = 'q8Zt41LmPx02';":         true, // ship:allow-secret: fake credential shape
		"const password = 'Pa$$w0rd2027';":                          true, // ship:allow-secret: fake credential shape
		"const mailToken = 'q8Zt41LmPx02';":                         true, // ship:allow-secret: fake credential shape
		"const c = { pwd: 'hunter2222' };":                          true, // ship:allow-secret: fake credential shape
		"h.set('Authorization', 'Bearer 3f9c0d77aa21be44c1');":      true, // ship:allow-secret: fake credential shape
		"h.set('Authorization', 'Bearer ' + token);":                false,
		"const u = `/reset?token=${token}`;":                        false,
		"const n = Math.random(); api.get('/users');":               false,
		"export interface Login { user: string; password: string }": false,
	} {
		plan, err := Order(t.Context(), &fakeSource{files: map[string]string{
			"package.json": `{"dependencies":{"react":"19"}}`, "src/a.ts": body + "\n"}})
		if err != nil {
			t.Fatal(err)
		}
		if f, _ := plan.File("src/a.ts"); !f.Client || f.Quiet == read {
			t.Errorf("%s: client %v, quiet %v; want it read: %v", body, f.Client, f.Quiet, read)
		}
	}
	plan, err := Order(t.Context(), &fakeSource{files: map[string]string{
		"package.json": `{"dependencies":{"@angular/core":"20"}}`, "src/a.component.html": `<div [innerHtml]="v"></div>`}})
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := plan.File("src/a.component.html"); f.Quiet {
		t.Error("[innerHtml] is not read")
	}
}

func TestSides(t *testing.T) {
	const (
		angular = `{"dependencies":{"@angular/core":"19"}}`
		react   = `{"dependencies":{"react":"19","react-dom":"19"}}`
		service = "import { Injectable } from '@angular/core';\nexport class S {}\n"
		model   = "export interface User { id: string }\n"
		ctrl    = "import { Controller } from '@nestjs/common';\n@Controller('users')\nexport class C {}\n"
		handler = "package api\n\nfunc get(w http.ResponseWriter, r *http.Request) {}\n"
		bypass  = "import { Pipe } from '@angular/core';\nthis.s.bypassSecurityTrustHtml(v);\n"
	)
	for _, tc := range []struct {
		name       string
		files      map[string]string
		paths      []string // what a scan reads, in order
		quiet      []string
		clientOnly bool
	}{
		{
			name:       "angular alone",
			files:      map[string]string{"package.json": angular, "angular.json": "{}", "src/a.service.ts": service, "src/user.ts": model, "src/safe.pipe.ts": bypass},
			paths:      []string{"angular.json", "package.json", "src/safe.pipe.ts"},
			quiet:      []string{"src/a.service.ts", "src/user.ts"},
			clientOnly: true,
		},
		{
			name: "react with tooling in node",
			files: map[string]string{"package.json": react, "vite.config.ts": "export default {}", "scripts/gen.js": "const { execSync } = require('child_process');\nexecSync('x');\n", "web-e2e/a.json": "{}",
				"src/api.ts": "export const get = () => api.get('/users');\n", "src/App.tsx": "export const App = () => <p/>;\n"},
			paths:      []string{"scripts/gen.js", "package.json", "vite.config.ts"},
			quiet:      []string{"src/App.tsx", "src/api.ts", "web-e2e/a.json"},
			clientOnly: true,
		},
		{
			name: "monorepo, the client sorts first",
			files: map[string]string{"app/package.json": angular, "app/safe.pipe.ts": bypass, "app/user.ts": model,
				"zeta/go.mod": "module z\n", "zeta/api.go": handler, "zeta/util.go": "package api\n"},
			paths: []string{"zeta/api.go", "app/package.json", "zeta/go.mod", "zeta/util.go", "app/safe.pipe.ts"},
			quiet: []string{"app/user.ts"},
		},
		{
			name: "nx, one package.json for both",
			files: map[string]string{"package.json": `{"dependencies":{"@angular/core":"19","@nestjs/core":"11"}}`,
				"apps/api/users.controller.ts": ctrl, "apps/web/a.service.ts": service, "libs/user.ts": model,
				"apps/web/a.component.html": "<p>{{ x }}</p>\n"},
			paths: []string{"apps/api/users.controller.ts", "libs/user.ts", "package.json"},
			quiet: []string{"apps/web/a.component.html", "apps/web/a.service.ts"},
		},
		{
			name:  "next.js is server code",
			files: map[string]string{"package.json": `{"dependencies":{"next":"16","react":"19"}}`, "app/page.tsx": "export default () => <p/>;\n"},
			paths: []string{"app/page.tsx", "package.json"},
		},
		{
			name:  "angular rendered on a server",
			files: map[string]string{"package.json": `{"dependencies":{"@angular/core":"19","@angular/ssr":"19","express":"5"}}`, "src/a.service.ts": service},
			paths: []string{"package.json", "src/a.service.ts"},
		},
		{
			name: "a library's package.json without dependencies",
			files: map[string]string{"package.json": angular, "lib/package.json": `{"ngPackage":{}}`,
				"lib/user.ts": model},
			paths:      []string{"lib/package.json", "package.json"},
			quiet:      []string{"lib/user.ts"},
			clientOnly: true,
		},
		{
			name: "build scripts and configuration are no backend",
			files: map[string]string{"package.json": react, "build.gradle": "apply plugin: 'base'\n", "deploy/app.yaml": "a: 1\n",
				"src/App.tsx": "export const App = () => <p/>;\n"},
			paths:      []string{"build.gradle", "deploy/app.yaml", "package.json"},
			quiet:      []string{"src/App.tsx"},
			clientOnly: true,
		},
		{
			name: "credentials and settings of a client are read",
			files: map[string]string{"package.json": angular, "src/environments/environment.ts": "export const e = {};\n",
				"src/mq.ts":               "const u = 'amqp://svc:hunter22@mq';\n", // ship:allow-secret: fake credential shape
				"src/assets/i18n/de.json": `{"save":"Speichern"}`, "src/index.html": "<script>document.write(location.hash)</script>\n"},
			paths:      []string{"package.json", "src/environments/environment.ts", "src/index.html", "src/mq.ts"},
			quiet:      []string{"src/assets/i18n/de.json"},
			clientOnly: true,
		},
		{
			name: "server functions beside a client",
			files: map[string]string{"package.json": react, "src/App.tsx": "export const App = () => <p/>;\n",
				"api/users.ts":               "export default async (r: any) => sql.query(`SELECT * FROM u WHERE id = ${r.id}`);\n",
				"api/me.js":                  "export default function handler(req, res) { res.json(me(req)); }\n",
				"supabase/functions/a/go.ts": "import { x } from 'https://deno.land/x/a.ts';\nx();\n"},
			paths: []string{"api/users.ts", "api/me.js", "package.json", "supabase/functions/a/go.ts"},
			quiet: []string{"src/App.tsx"},
		},
		{
			name: "a backend in one module with its user interface",
			files: map[string]string{"package.json": angular, "pom.xml": "<project/>\n", "infra/role.json": `{"Action":"*"}`,
				"src/main/resources/templates/a.html": "<p>plain</p>\n", "src/main/webapp/app/a.component.html": "<p>{{ x }}</p>\n",
				"tools/go.mod": "module t\n", "tools/src/page.html": "<p>{{ .X }}</p>\n"},
			paths: []string{"infra/role.json", "package.json", "pom.xml", "src/main/resources/templates/a.html",
				"tools/go.mod", "tools/src/page.html"},
			quiet:      []string{"src/main/webapp/app/a.component.html"},
			clientOnly: true,
		},
		{
			name:  "a package.json that does not parse",
			files: map[string]string{"package.json": "{", "src/a.service.ts": service},
			paths: []string{"package.json", "src/a.service.ts"},
		},
		{
			name:  "no package.json",
			files: map[string]string{"src/a.service.ts": service},
			paths: []string{"src/a.service.ts"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := Order(t.Context(), &fakeSource{files: tc.files})
			if err != nil {
				t.Fatal(err)
			}
			if got := plan.Paths(); !slices.Equal(got, tc.paths) {
				t.Errorf("paths %q, want %q", got, tc.paths)
			}
			var quiet []string
			for _, f := range plan.Files {
				if f.Quiet {
					quiet = append(quiet, f.Path)
				}
			}
			if !slices.Equal(quiet, tc.quiet) {
				t.Errorf("quiet %q, want %q", quiet, tc.quiet)
			}
			if got := plan.ClientOnly(); got != tc.clientOnly {
				t.Errorf("ClientOnly = %v, want %v", got, tc.clientOnly)
			}
			// The judge can still ask for a quiet file.
			for _, q := range tc.quiet {
				if got := plan.Resolve([]string{q}, "x"); !slices.Equal(got, []string{q}) {
					t.Errorf("Resolve(%q) = %q", q, got)
				}
			}
		})
	}
}
