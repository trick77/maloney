package files

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/gitrepo"
)

// fakeSource is an in-memory tree. Entries hands out a fresh slice in the
// order given (sorted when nil), so a caller that mutates it is caught.
type fakeSource struct {
	files map[string]string
	order []string
	modes map[string]string
	errs  map[string]error
	// onRead runs before each read.
	onRead func(path string)
}

func (f *fakeSource) Entries() []gitrepo.Entry {
	order := f.order
	if order == nil {
		order = slices.Sorted(maps.Keys(f.files))
	}
	out := make([]gitrepo.Entry, 0, len(order))
	for _, p := range order {
		mode := "100644"
		if m, ok := f.modes[p]; ok {
			mode = m
		}
		out = append(out, gitrepo.Entry{Path: p, Mode: mode, Size: int64(len(f.files[p]))})
	}
	return out
}

func (f *fakeSource) Read(ctx context.Context, path string, _ int64) ([]byte, error) {
	if f.onRead != nil {
		f.onRead(path)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := f.errs[path]; err != nil {
		return nil, err
	}
	return []byte(f.files[path]), nil
}

type fixture struct {
	name    string
	files   map[string]string
	order   []string
	quiet   []string            // in the plan, not read
	imports map[string][]string // per path; a path not listed imports nothing
	entries []string
	skipped map[string]string
	ecos    map[string]Ecosystem // spot checks
}

var javaFixture = fixture{
	name: "java",
	files: map[string]string{
		"pom.xml":   "<project><artifactId>shop</artifactId></project>\n",
		"README.md": "# shop\n",
		"src/main/java/com/acme/user/UserController.java": `package com.acme.user;

import com.acme.user.service.UserService;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/users")
public class UserController {
    private final UserService service;

    @GetMapping("/{id}")
    public User get(@PathVariable String id) { return service.find(id); }
}
`,
		"src/main/java/com/acme/user/service/UserService.java": `package com.acme.user.service;

import com.acme.user.repo.UserRepository;
import static com.acme.util.Strings.trim;

public class UserService {
    private final UserRepository repo;

    public User find(String id) { return repo.byId(trim(id)); }
}
`,
		"src/main/java/com/acme/user/repo/UserRepository.java": `package com.acme.user.repo;

public class UserRepository {
    public User byId(String id) {
        return em.createQuery("select u from User u where u.id = '" + id + "'").getSingleResult();
    }
}
`,
		"src/main/java/com/acme/util/Strings.java":            "package com.acme.util;\n\npublic final class Strings {\n    public static String trim(String s) { return s.strip(); }\n}\n",
		"src/main/java/com/acme/util/Shell.java":              "package com.acme.util;\n\npublic final class Shell {\n    public static void run(String c) throws Exception { Runtime.getRuntime().exec(c); }\n}\n",
		"src/main/resources/application.yaml":                 "server:\n  port: 8080\n",
		"src/test/java/com/acme/user/UserControllerTest.java": "package com.acme.user;\n\nimport com.acme.user.UserController;\nimport org.junit.jupiter.api.Test;\n\nclass UserControllerTest {\n    @Test void get() {}\n}\n",
	},
	order: []string{
		"src/main/java/com/acme/user/UserController.java",
		"src/main/java/com/acme/user/service/UserService.java",
		"src/main/java/com/acme/user/repo/UserRepository.java",
		"src/main/java/com/acme/util/Strings.java",
		"src/main/java/com/acme/util/Shell.java",
		"pom.xml",
		"src/main/resources/application.yaml",
	},
	imports: map[string][]string{
		"src/main/java/com/acme/user/UserController.java":      {"src/main/java/com/acme/user/service/UserService.java"},
		"src/main/java/com/acme/user/service/UserService.java": {"src/main/java/com/acme/user/repo/UserRepository.java", "src/main/java/com/acme/util/Strings.java"},
	},
	entries: []string{"src/main/java/com/acme/user/UserController.java"},
	skipped: map[string]string{"README.md": ReasonDocs, "src/test/java/com/acme/user/UserControllerTest.java": ReasonTest},
	ecos:    map[string]Ecosystem{"src/main/java/com/acme/util/Shell.java": Java, "pom.xml": Other},
}

var goFixture = fixture{
	name: "go",
	files: map[string]string{
		"go.mod": "module example.com/shop\n\ngo 1.22\n",
		"go.sum": "example.com/x v1.0.0 h1:abc=\n",
		"cmd/server/main.go": `package main

import (
	"net/http"

	"example.com/shop/internal/handler"
)

func main() {
	http.HandleFunc("/users", handler.Users)
	_ = http.ListenAndServe(":8080", nil)
}
`,
		"internal/handler/handler.go": `package handler

import (
	"net/http"

	"example.com/shop/internal/store"
)

func Users(w http.ResponseWriter, r *http.Request) { store.Find(r.URL.Query().Get("id")) }
`,
		"internal/handler/handler_test.go": "package handler\n\nimport \"testing\"\n\nfunc TestUsers(t *testing.T) {}\n",
		"internal/store/store.go": `package store

import (
	"database/sql"
	"fmt"
)

var db *sql.DB

func Find(id string) { db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id)) }
`,
		"internal/store/store_test.go": "package store\n\nimport \"testing\"\n\nfunc TestFind(t *testing.T) {}\n",
		"internal/hash/hash.go":        "package hash\n\nimport \"crypto/md5\"\n\nfunc Sum(b []byte) [16]byte { return md5.Sum(b) }\n",
		"vendor/golang.org/x/y/y.go":   "package y\n",
	},
	order: []string{
		"cmd/server/main.go",
		"internal/handler/handler.go",
		"internal/store/store.go",
		"internal/hash/hash.go",
		"go.mod",
	},
	imports: map[string][]string{
		"cmd/server/main.go":          {"internal/handler/handler.go"},
		"internal/handler/handler.go": {"internal/store/store.go"},
	},
	entries: []string{"cmd/server/main.go", "internal/handler/handler.go"},
	skipped: map[string]string{
		"go.sum": ReasonLockfile, "vendor/golang.org/x/y/y.go": ReasonBuildDir,
		"internal/handler/handler_test.go": ReasonTest, "internal/store/store_test.go": ReasonTest,
	},
	ecos: map[string]Ecosystem{"internal/store/store.go": Go, "go.mod": Other},
}

var tsjsFixture = fixture{
	name: "tsjs",
	files: map[string]string{
		"package.json":  `{"name":"api","dependencies":{"@nestjs/core":"10"}}`,
		"tsconfig.json": "{}\n",
		"src/main.ts": `import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module.js';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await app.listen(3000);
}
`,
		"src/app.module.ts": `import { Module } from '@nestjs/common';
import { UsersModule } from './users/users.module';

@Module({ imports: [UsersModule] })
export class AppModule {}
`,
		"src/users/users.module.ts": `import { Module } from '@nestjs/common';
import { UsersController } from './users.controller';
import { UsersService } from './users.service';

@Module({ controllers: [UsersController], providers: [UsersService] })
export class UsersModule {}
`,
		"src/users/users.controller.ts": `import { Controller, Get, Param } from '@nestjs/common';
import { UsersService } from './users.service';

@Controller('users')
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get(':id')
  find(@Param('id') id: string) {
    return this.users.find(id);
  }
}
`,
		"src/users/users.service.ts": `import { Injectable } from '@nestjs/common';
import { UsersRepository } from './users.repository';

@Injectable()
export class UsersService {
  constructor(private readonly repo: UsersRepository) {}
  find(id: string) { return this.repo.find(id); }
}
`,
		"src/users/users.repository.ts": "import { DataSource } from 'typeorm';\n\nexport class UsersRepository {\n  constructor(private readonly ds: DataSource) {}\n  find(id: string) {\n    return this.ds.query(`SELECT * FROM users WHERE id = ${id}`);\n  }\n}\n",
		"src/users/users.controller.spec.ts": `import { Test } from '@nestjs/testing';
import { UsersController } from './users.controller';

describe('UsersController', () => {});
`,
		"src/legacy/app.js": `const express = require('express');
const db = require('./db');

const app = express();
app.get('/export', (req, res) => {
  res.json(db.dump(req.query.table));
});
`,
		"src/legacy/db/index.js": "const { execSync } = require('child_process');\n\nmodule.exports = { dump: t => execSync('pg_dump -t ' + t) };\n",
	},
	order: []string{
		"src/legacy/app.js",
		"src/legacy/db/index.js",
		"src/users/users.controller.ts",
		"src/users/users.service.ts",
		"src/users/users.repository.ts",
		"package.json",
		"src/app.module.ts",
		"src/main.ts",
		"src/users/users.module.ts",
		"tsconfig.json",
	},
	imports: map[string][]string{
		"src/main.ts":                   {"src/app.module.ts"},
		"src/app.module.ts":             {"src/users/users.module.ts"},
		"src/users/users.module.ts":     {"src/users/users.controller.ts", "src/users/users.service.ts"},
		"src/users/users.controller.ts": {"src/users/users.service.ts"},
		"src/users/users.service.ts":    {"src/users/users.repository.ts"},
		"src/legacy/app.js":             {"src/legacy/db/index.js"},
	},
	entries: []string{"src/legacy/app.js", "src/users/users.controller.ts"},
	skipped: map[string]string{"src/users/users.controller.spec.ts": ReasonTest},
	ecos: map[string]Ecosystem{
		"src/users/users.module.ts": TSJS, "src/users/users.service.ts": TSJS, "src/legacy/app.js": TSJS,
	},
}

var angularFixture = fixture{
	name: "angular",
	files: map[string]string{
		"angular.json": "{}\n",
		"package.json": `{"dependencies":{"@angular/core":"17"}}`,
		"src/main.ts": `import { bootstrapApplication } from '@angular/platform-browser';
import { provideRouter } from '@angular/router';
import { routes } from './app/app.routes';

bootstrapApplication(Shell, { providers: [provideRouter(routes)] });
`,
		"src/app/app.routes.ts": `import { Routes } from '@angular/router';
import { UserComponent } from './user/user.component';

export const routes: Routes = [{ path: 'users/:id', component: UserComponent }];
`,
		"src/app/user/user.component.ts": `import { Component } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { UserService } from '../services/user.service';

@Component({
  selector: 'app-user',
  templateUrl: './user.component.html',
  styleUrls: ['./user.component.css'],
})
export class UserComponent {
  constructor(private route: ActivatedRoute, private users: UserService) {}
}
`,
		"src/app/user/user.component.html": "<h1>{{ user.name }}</h1>\n<div [innerHTML]=\"user.bio\"></div>\n",
		"src/app/user/user.component.css":  "h1 { color: red; }\n",
		"src/app/user/user.component.spec.ts": "import { TestBed } from '@angular/core/testing';\nimport { UserComponent } from './user.component';\n\n" +
			"describe('UserComponent', () => { beforeEach(() => TestBed.configureTestingModule({ imports: [UserComponent] })); });\n",
		"src/app/services/user.service.ts": "import { Injectable } from '@angular/core';\nimport { HttpClient } from '@angular/common/http';\n\n@Injectable({ providedIn: 'root' })\nexport class UserService {\n  constructor(private http: HttpClient) {}\n  get(id: string) { return this.http.get(`/api/users/${id}`); }\n}\n",
		"src/app/shared/safe-html.pipe.ts": `import { Pipe, PipeTransform } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';

@Pipe({ name: 'safeHtml', standalone: true })
export class SafeHtmlPipe implements PipeTransform {
  constructor(private s: DomSanitizer) {}
  transform(v: string) { return this.s.bypassSecurityTrustHtml(v); }
}
`,
		"src/environments/environment.ts": "export const environment = { production: false, apiUrl: '/api' };\n",
	},
	order: []string{
		"angular.json",
		"package.json",
		"src/app/shared/safe-html.pipe.ts",
		"src/app/user/user.component.html",
		"src/environments/environment.ts",
	},
	quiet: []string{"src/app/app.routes.ts", "src/app/services/user.service.ts", "src/app/user/user.component.ts", "src/main.ts"},
	imports: map[string][]string{
		"src/main.ts":                    {"src/app/app.routes.ts"},
		"src/app/app.routes.ts":          {"src/app/user/user.component.ts"},
		"src/app/user/user.component.ts": {"src/app/services/user.service.ts", "src/app/user/user.component.html"},
	},
	entries: []string{"src/app/app.routes.ts", "src/app/user/user.component.ts", "src/main.ts"},
	skipped: map[string]string{"src/app/user/user.component.css": ReasonUnknown, "src/app/user/user.component.spec.ts": ReasonTest},
	ecos: map[string]Ecosystem{
		"src/app/user/user.component.html": Angular, "src/app/services/user.service.ts": Angular,
		"src/app/shared/safe-html.pipe.ts": Angular, "src/environments/environment.ts": Angular,
	},
}

var reactFixture = fixture{
	name: "react",
	files: map[string]string{
		"package.json":   `{"dependencies":{"react":"18"}}`,
		"vite.config.ts": "import { defineConfig } from 'vite';\nimport react from '@vitejs/plugin-react';\n\nexport default defineConfig({ plugins: [react()] });\n",
		"src/main.tsx": `import React from 'react';
import { createBrowserRouter, RouterProvider } from 'react-router-dom';
import Profile from './pages/Profile';

const router = createBrowserRouter([{ path: '/u/:id', element: <Profile /> }]);
`,
		"src/pages/Profile.tsx": `import { useParams } from 'react-router-dom';
import { fetchUser } from '@/api/client';
import Bio from '../components/Bio';

export default function Profile() {
  const { id } = useParams();
  return <Bio html={fetchUser(id).bio} />;
}
`,
		"src/components/Bio.tsx":          "export default function Bio({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n}\n",
		"src/components/Raw.jsx":          "export const Raw = ({ s }) => {\n  document.getElementById('x').innerHTML = s;\n  return null;\n};\n",
		"src/api/client.ts":               "export async function fetchUser(id: string) {\n  return fetch(`/api/users/${id}`).then(r => r.json());\n}\n",
		"src/App.test.tsx":                "import { render } from '@testing-library/react';\nimport Profile from './pages/Profile';\n\ntest('renders', () => render(<Profile />));\n",
		"src/components/__tests__/Bio.js": "import Bio from '../Bio';\n\nit('renders raw html', () => { document.body.innerHTML = '<script>x</script>'; });\n",
		"dist/assets/index-abc.js":        "var a=1;",
	},
	order: []string{
		"package.json",
		"vite.config.ts",
		"src/components/Bio.tsx",
		"src/components/Raw.jsx",
	},
	quiet: []string{"src/api/client.ts", "src/main.tsx", "src/pages/Profile.tsx"},
	imports: map[string][]string{
		"src/main.tsx":          {"src/pages/Profile.tsx"},
		"src/pages/Profile.tsx": {"src/api/client.ts", "src/components/Bio.tsx"},
	},
	entries: []string{"src/components/Bio.tsx", "src/main.tsx", "src/pages/Profile.tsx"},
	skipped: map[string]string{
		"dist/assets/index-abc.js": ReasonBuildDir, "src/App.test.tsx": ReasonTest, "src/components/__tests__/Bio.js": ReasonTest,
	},
	ecos: map[string]Ecosystem{"src/main.tsx": React, "src/api/client.ts": React, "src/components/Raw.jsx": React},
}

var pythonFixture = fixture{
	name: "python",
	files: map[string]string{
		"requirements.txt": "flask==3.0\n",
		"README.rst":       "shop\n",
		"app/__init__.py":  "from flask import Flask\nfrom .routes import bp\n\n\ndef create_app():\n    app = Flask(__name__)\n    app.register_blueprint(bp)\n    return app\n",
		"app/routes.py": `from flask import Blueprint, request
from app.services import users

bp = Blueprint("main", __name__)


@bp.route("/users")
def list_users():
    return users.search(request.args.get("q"))
`,
		"app/services/__init__.py": "",
		"app/services/users.py":    "from ..db import query\n\n\ndef search(q):\n    return query(q)\n",
		"app/db.py":                "import sqlite3\n\n\ndef query(q):\n    return sqlite3.connect(\"x\").execute(f\"SELECT * FROM users WHERE name = '{q}'\")\n",
		"app/utils/shell.py":       "import subprocess\n\n\ndef run(c):\n    return subprocess.run(c, shell=True)\n",
		"proj/settings.py":         "DEBUG = True\nSECRET_KEY = \"django-insecure-abcdef\"\n",
		"proj/urls.py":             "from django.urls import path\nfrom . import views\n\nurlpatterns = [path(\"\", views.index)]\n",
		"proj/views.py":            "from django.http import HttpResponse\n\n\ndef index(request):\n    return HttpResponse(\"ok\")\n",
		"tests/test_routes.py":     "from app.routes import list_users\n\n\ndef test_list():\n    pass\n",
		"tests/conftest.py":        "import pytest\n\n\n@pytest.fixture\ndef password():\n    return \"hunter2\"\n",
	},
	order: []string{
		"app/routes.py",
		"app/services/users.py",
		"app/db.py",
		"proj/urls.py",
		"proj/views.py",
		"app/utils/shell.py",
		"proj/settings.py",
		"app/__init__.py",
		"requirements.txt",
	},
	imports: map[string][]string{
		"app/__init__.py":       {"app/routes.py"},
		"app/routes.py":         {"app/services/users.py"},
		"app/services/users.py": {"app/db.py"},
		"proj/urls.py":          {"proj/views.py"},
	},
	entries: []string{"app/routes.py", "proj/urls.py", "proj/views.py"},
	skipped: map[string]string{
		"README.rst": ReasonDocs, "app/services/__init__.py": ReasonEmpty,
		"tests/test_routes.py": ReasonTest, "tests/conftest.py": ReasonTest,
	},
	ecos: map[string]Ecosystem{"proj/settings.py": Python, "requirements.txt": Other},
}

var fixtures = []fixture{javaFixture, goFixture, tsjsFixture, angularFixture, reactFixture, pythonFixture}

func TestOrderFixtures(t *testing.T) {
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			plan, err := Order(t.Context(), &fakeSource{files: fx.files})
			if err != nil {
				t.Fatal(err)
			}
			if got := plan.Paths(); !slices.Equal(got, fx.order) {
				t.Errorf("order:\n got %q\nwant %q", got, fx.order)
			}
			var entries, quiet []string
			for _, f := range plan.Files {
				if f.Quiet {
					quiet = append(quiet, f.Path)
				}
				want := fx.imports[f.Path]
				if !slices.Equal(f.Imports, want) && len(f.Imports)+len(want) > 0 {
					t.Errorf("%s imports %q, want %q", f.Path, f.Imports, want)
				}
				if f.EntryPoint {
					entries = append(entries, f.Path)
				}
			}
			slices.Sort(entries)
			if !slices.Equal(entries, fx.entries) {
				t.Errorf("entry points %q, want %q", entries, fx.entries)
			}
			if !slices.Equal(quiet, fx.quiet) {
				t.Errorf("quiet %q, want %q", quiet, fx.quiet)
			}
			skipped := map[string]string{}
			for _, s := range plan.Skipped {
				skipped[s.Path] = s.Reason
			}
			if !maps.Equal(skipped, fx.skipped) {
				t.Errorf("skipped %v, want %v", skipped, fx.skipped)
			}
			for p, want := range fx.ecos {
				if f, _ := plan.File(p); f.Ecosystem != want {
					t.Errorf("%s ecosystem %q, want %q", p, f.Ecosystem, want)
				}
			}
			// every entry exactly once: scanned or skipped
			seen := map[string]int{}
			for _, f := range plan.Files {
				seen[f.Path]++
			}
			for _, s := range plan.Skipped {
				seen[s.Path]++
			}
			for p := range fx.files {
				if seen[p] != 1 {
					t.Errorf("%s appears %d times", p, seen[p])
				}
			}
		})
	}
}

func TestOrderDeterministic(t *testing.T) {
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			base, err := Order(t.Context(), &fakeSource{files: fx.files})
			if err != nil {
				t.Fatal(err)
			}
			sorted := slices.Sorted(maps.Keys(fx.files))
			perms := [][]string{slices.Clone(sorted), slices.Clone(sorted)}
			slices.Reverse(perms[0])
			perms[1] = append(perms[1][len(sorted)/2:], perms[1][:len(sorted)/2]...)
			for _, order := range perms {
				src := &fakeSource{files: fx.files, order: order}
				before := src.Entries()
				got, err := Order(t.Context(), src)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got.Files, base.Files) || !reflect.DeepEqual(got.Skipped, base.Skipped) {
					t.Errorf("order %q: plan differs:\n got %q\nwant %q", order, got.Paths(), base.Paths())
				}
				if g, b := HashPaths(got.Paths()), HashPaths(base.Paths()); g != b {
					t.Errorf("order %q: hash %s, want %s", order, g, b)
				}
				if !reflect.DeepEqual(src.Entries(), before) {
					t.Error("entries changed")
				}
			}
		})
	}
}

func TestOrderSkipsByContent(t *testing.T) {
	src := &fakeSource{
		files: map[string]string{
			"a.go":           "package a\n",
			"bin.py":         "x = 1\x00\x00",
			"latin1.java":    "class A { String s = \"M\xfcller\"; }",
			"gen.go":         "// Code generated by mockgen. DO NOT EDIT.\npackage a\n",
			"client.ts":      "/**\n * Generated by OpenAPI Generator\n */\nexport class Api {}\n",
			"broken.ts":      "export {}\n",
			"link.go":        "a.go",
			"logo.png":       "png",
			"handwritten.go": "package a\n\n// This mentions code generation but is written by hand.\n",
			// generated-code banners outside a source file's leading comment
			".github/workflows/ci.yaml": "jobs:\n  proto:\n    # code generated by protoc must be up to date, do not edit it by hand\n    run: make proto\n",
			"Makefile":                  "# Code generated by protoc lands in api/, do not edit it.\nproto:\n\tprotoc api.proto\n",
			"late.go":                   "package a\n\n" + strings.Repeat("// filler line for the header window\n", 20) + "// Code generated by hand. DO NOT EDIT.\n",
		},
		modes: map[string]string{"link.go": "120000"},
		errs:  map[string]error{"broken.ts": errors.New("git said no")},
	}
	plan, err := Order(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := plan.Paths(), []string{".github/workflows/ci.yaml", "Makefile", "a.go", "handwritten.go", "late.go", "latin1.java"}; !slices.Equal(got, want) {
		t.Errorf("paths %q, want %q", got, want)
	}
	want := map[string]int{
		ReasonBinary: 2, ReasonGenerated: 2, ReasonUnreadable: 1, ReasonNotRegular: 1,
	}
	if !maps.Equal(plan.SkippedByReason, want) {
		t.Errorf("by reason %v, want %v", plan.SkippedByReason, want)
	}
	if !slices.IsSortedFunc(plan.Skipped, func(a, b Skipped) int { return strings.Compare(a.Path, b.Path) }) {
		t.Errorf("skipped not sorted: %v", plan.Skipped)
	}
}

// A source that answers no read any more fails the plan: skipping every
// file after it would cut the plan short. A fault of one file stays a skip.
func TestOrderBrokenSourceFails(t *testing.T) {
	src := &fakeSource{
		files: goFixture.files,
		errs:  map[string]error{"internal/handler/handler.go": fmt.Errorf("read: %w", gitrepo.ErrReaderBroken)},
	}
	if plan, err := Order(t.Context(), src); !errors.Is(err, gitrepo.ErrReaderBroken) || plan != nil {
		t.Fatalf("Order() = %v, %v; want ErrReaderBroken", plan, err)
	}
	for _, perFile := range []error{gitrepo.ErrNoEntry, gitrepo.ErrNotFile, gitrepo.ErrFileTooLarge} {
		src.errs = map[string]error{"internal/handler/handler.go": fmt.Errorf("read: %w", perFile)}
		plan, err := Order(t.Context(), src)
		if err != nil || plan.SkippedByReason[ReasonUnreadable] != 1 {
			t.Errorf("Order() with %v = %v; want one unreadable skip", perFile, err)
		}
	}
}

// Hand-written packages named like build output are scanned; a module's
// output beside its manifest and the root's are not.
func TestOrderOutputDirsByLayout(t *testing.T) {
	src := &fakeSource{files: map[string]string{
		"pom.xml":        "<project/>\n",
		"module/pom.xml": "<project/>\n",
		"src/main/java/com/acme/coverage/CoverageController.java": "package com.acme.coverage;\nclass CoverageController {}\n",
		"internal/build/handler.go":                               "package build\n",
		"module/target/classes/X.class":                           "cafebabe",
		"module/target/App.java":                                  "class App {}\n",
		"dist/app.js":                                             "var a=1;\n",
	}}
	plan, err := Order(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"src/main/java/com/acme/coverage/CoverageController.java", "internal/build/handler.go"} {
		if _, ok := plan.File(p); !ok {
			t.Errorf("%s not scanned", p)
		}
	}
	skipped := map[string]string{}
	for _, s := range plan.Skipped {
		skipped[s.Path] = s.Reason
	}
	for _, p := range []string{"module/target/classes/X.class", "module/target/App.java", "dist/app.js"} {
		if skipped[p] != ReasonBuildDir {
			t.Errorf("%s: skipped as %q, want %q", p, skipped[p], ReasonBuildDir)
		}
	}
}

func TestOrderContextError(t *testing.T) {
	t.Run("cancelled before", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := Order(ctx, &fakeSource{files: goFixture.files}); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
	t.Run("cancelled during", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		src := &fakeSource{files: goFixture.files, onRead: func(p string) {
			if p == "internal/handler/handler.go" {
				cancel()
			}
		}}
		if _, err := Order(ctx, src); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
	t.Run("nothing to read", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := Order(ctx, &fakeSource{files: map[string]string{"logo.png": "x"}}); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

// A hub imported by every entry point is placed once, and the walk stops at
// MaxImportsPerEntry new files.
func TestOrderImportBound(t *testing.T) {
	files := map[string]string{}
	var imports strings.Builder
	for i := range MaxImportsPerEntry + 3 {
		name := string(rune('a'+i)) + ".js"
		files["lib/"+name] = "module.exports = 1;\n"
		imports.WriteString("require('../lib/" + name + "');\n")
	}
	files["routes/one.js"] = imports.String() + "app.get('/one', h);\n"
	files["routes/two.js"] = "require('../lib/a.js');\napp.get('/two', h);\n"
	plan, err := Order(t.Context(), &fakeSource{files: files})
	if err != nil {
		t.Fatal(err)
	}
	got := plan.Paths()
	if got[0] != "routes/one.js" || got[MaxImportsPerEntry+1] != "routes/two.js" {
		t.Errorf("order %q", got)
	}
	if len(got) != len(files) {
		t.Errorf("%d files placed, want %d", len(got), len(files))
	}
}

// A routes file importing more controllers than the bound neither places nor
// walks them: each controller keeps its slot with its service right behind.
func TestOrderHubEntryPoint(t *testing.T) {
	files := map[string]string{}
	var hub strings.Builder
	var want []string
	for i := range MaxImportsPerEntry + 2 {
		c, s := fmt.Sprintf("controllers/c%02d.js", i), fmt.Sprintf("services/s%02d.js", i)
		files[c] = fmt.Sprintf("const s = require('../%s');\nrouter.get('/c%02d', s.handle);\n", s, i)
		files[s] = "module.exports = { handle() {} };\n"
		hub.WriteString("require('../" + c + "');\n")
		want = append(want, c, s)
	}
	files["routes/index.js"] = hub.String() + "app.use('/api', router);\napp.get('/health', ok);\n"
	want = append(want, "routes/index.js")
	plan, err := Order(t.Context(), &fakeSource{files: files})
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Paths(); !slices.Equal(got, want) {
		t.Errorf("order:\n got %q\nwant %q", got, want)
	}
}

func TestEcosystems(t *testing.T) {
	plan, err := Order(t.Context(), &fakeSource{files: angularFixture.files})
	if err != nil {
		t.Fatal(err)
	}
	got := plan.Ecosystems([]string{"src/environments/environment.ts", "src/main.ts", "angular.json", "src/app/app.routes.ts", "missing.ts"})
	if want := []Ecosystem{Angular, Other}; !slices.Equal(got, want) {
		t.Errorf("Ecosystems = %q, want %q", got, want)
	}
}
