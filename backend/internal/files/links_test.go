package files

import (
	"slices"
	"testing"
)

// linkCase is an entry point and the file behind it that holds the flaw,
// linked by something other than an import line.
type linkCase struct {
	name  string
	files map[string]string
	entry string
	sink  string
}

var linkCases = []linkCase{
	{
		name: "java same package",
		files: map[string]string{
			"src/main/java/com/acme/invoice/InvoiceController.java": "package com.acme.invoice;\n@RestController\npublic class InvoiceController {\n  private final InvoiceService service;\n}\n",
			"src/main/java/com/acme/invoice/InvoiceService.java":    "package com.acme.invoice;\n@Service\npublic class InvoiceService {}\n",
		},
		entry: "src/main/java/com/acme/invoice/InvoiceController.java",
		sink:  "src/main/java/com/acme/invoice/InvoiceService.java",
	},
	{
		name: "java implementation of an imported interface",
		files: map[string]string{
			"src/main/java/com/acme/web/UserController.java":           "package com.acme.web;\nimport com.acme.service.UserService;\n@RestController\npublic class UserController {\n  private final UserService service;\n}\n",
			"src/main/java/com/acme/service/UserService.java":          "package com.acme.service;\npublic interface UserService { Object find(String q); }\n",
			"src/main/java/com/acme/service/impl/UserServiceImpl.java": "package com.acme.service.impl;\nimport com.acme.service.UserService;\n@Service\npublic class UserServiceImpl extends Base<String> implements Audited, UserService {}\n",
		},
		entry: "src/main/java/com/acme/web/UserController.java",
		sink:  "src/main/java/com/acme/service/impl/UserServiceImpl.java",
	},
	{
		name: "kotlin implementation in the same package",
		files: map[string]string{
			"src/main/kotlin/com/acme/UserController.kt": "package com.acme\n@RestController\nclass UserController(private val users: Users)\n",
			"src/main/kotlin/com/acme/Users.kt":          "package com.acme\ninterface Users\n",
			"src/main/kotlin/com/acme/SqlUsers.kt":       "package com.acme\n@Service\nclass SqlUsers(private val db: Db) : Users {}\n",
		},
		entry: "src/main/kotlin/com/acme/UserController.kt",
		sink:  "src/main/kotlin/com/acme/SqlUsers.kt",
	},
	{
		name: "go same package",
		files: map[string]string{
			"go.mod":              "module acme.test/shop\n",
			"invoice/handler.go":  "package invoice\n\nfunc (h *Handler) Get(w http.ResponseWriter, r *http.Request) { h.db.findInvoice(r.FormValue(\"q\")) }\n",
			"invoice/postgres.go": "package invoice\n\nfunc (d *DB) findInvoice(q string) {}\n",
		},
		entry: "invoice/handler.go",
		sink:  "invoice/postgres.go",
	},
	{
		name: "go implementation of an interface the handler declares",
		files: map[string]string{
			"go.mod":              "module acme.test/shop\n",
			"web/handler.go":      "package web\n\ntype Invoices interface {\n\tFindInvoice(ctx context.Context, q string) error\n\tDropInvoice(id int) error\n}\n\nfunc (h *Handler) Get(w http.ResponseWriter, r *http.Request) { h.invoices.FindInvoice(r.Context(), r.FormValue(\"q\")) }\n",
			"postgres/invoice.go": "package postgres\n\nfunc (d *DB) FindInvoice(ctx context.Context, q string) error { return nil }\n\nfunc (d *DB) DropInvoice(id int) error { return nil }\n",
		},
		entry: "web/handler.go",
		sink:  "postgres/invoice.go",
	},
	{
		name: "go implementation of an imported interface",
		files: map[string]string{
			"go.mod":              "module acme.test/shop\n",
			"web/handler.go":      "package web\n\nimport \"acme.test/shop/service\"\n\ntype Handler struct{ invoices service.Invoices }\n\nfunc (h *Handler) Get(w http.ResponseWriter, r *http.Request) { h.invoices.FindInvoice(r.FormValue(\"q\")) }\n",
			"service/invoices.go": "package service\n\ntype Invoices interface {\n\tFindInvoice(q string) error\n}\n",
			"postgres/invoice.go": "package postgres\n\nfunc (d *DB) FindInvoice(q string) error { return nil }\n",
		},
		entry: "web/handler.go",
		sink:  "postgres/invoice.go",
	},
	{
		name: "python name re-exported by its package",
		files: map[string]string{
			"app/routes.py":            "from app.services import InvoiceService\n\n@router.get(\"/i\")\ndef get(q: str):\n    return InvoiceService().find(q)\n",
			"app/services/__init__.py": "from .invoice import InvoiceService\n",
			"app/services/invoice.py":  "class InvoiceService:\n    def find(self, q): pass\n",
		},
		entry: "app/routes.py",
		sink:  "app/services/invoice.py",
	},
	{
		name: "python implementation of an imported base class",
		files: map[string]string{
			"app/routes.py":     "from app.ports import InvoiceRepo\n\n@router.get(\"/i\")\ndef get(q: str, repo: InvoiceRepo = Depends(make)):\n    return repo.find(q)\n",
			"app/ports.py":      "from abc import ABC\n\nclass InvoiceRepo(ABC):\n    def find(self, q): ...\n",
			"app/db/invoice.py": "from app import ports\n\nclass SqlInvoiceRepo(Audited, ports.InvoiceRepo):\n    def find(self, q): pass\n",
		},
		entry: "app/routes.py",
		sink:  "app/db/invoice.py",
	},
	{
		name: "java declaration with a quote in a comment",
		files: map[string]string{
			"web/Web.java":    "package web;\nimport svc.Users;\n@RestController\nclass Web { Users users; }\n",
			"svc/Users.java":  "package svc;\npublic interface Users {}\n",
			"db/DbUsers.java": "package db;\nimport svc.Users;\nclass DbUsers // don't extend\n  implements Users {}\n",
		},
		entry: "web/Web.java",
		sink:  "db/DbUsers.java",
	},
	{
		name: "kotlin controller that declares the interface itself",
		files: map[string]string{
			"a/Web.kt": "package a\ninterface Users\n@RestController\nclass Web(val users: Users)\n",
			"a/Sql.kt": "package a\n@Service\nclass Sql : Users {}\n",
		},
		entry: "a/Web.kt",
		sink:  "a/Sql.kt",
	},
	{
		name: "python base class with nested type arguments",
		files: map[string]string{
			"app/routes.py": "from app.ports import Repo\n\n@router.get(\"/i\")\ndef get(repo: Repo): return repo.find()\n",
			"app/ports.py":  "class Repo(Generic[T]): pass\n",
			"app/db.py":     "from app.ports import Repo\n\nclass Sql(Repo[dict[str, int]]): pass\n",
		},
		entry: "app/routes.py",
		sink:  "app/db.py",
	},
	{
		name: "python name read off an aliased package",
		files: map[string]string{
			"app/routes.py":            "import app.services as svc\n\n@router.get(\"/i\")\ndef get(): return svc.find()\n",
			"app/services/__init__.py": "from .invoice import *\n",
			"app/services/invoice.py":  "def find(): pass\n",
		},
		entry: "app/routes.py",
		sink:  "app/services/invoice.py",
	},
	{
		name: "go handler whose struct stands in another file",
		files: map[string]string{
			"go.mod":              "module acme.test/shop\n",
			"web/server.go":       "package web\n\nimport \"acme.test/shop/service\"\n\ntype Handler struct{ invoices service.Invoices }\n",
			"web/invoice.go":      "package web\n\nfunc (h *Handler) Get(w http.ResponseWriter, r *http.Request) { h.invoices.FindInvoice(r.FormValue(\"q\")) }\n",
			"service/invoices.go": "package service\n\ntype Invoices interface{ FindInvoice(q string) error }\n",
			"postgres/invoice.go": "package postgres\n\nfunc (d *DB) FindInvoice(q string) error { return nil }\n",
		},
		entry: "web/invoice.go",
		sink:  "postgres/invoice.go",
	},
	{
		name: "go implementation with a method from an embedded type of another package",
		files: map[string]string{
			"go.mod":        "module acme.test/shop\n",
			"web/h.go":      goUsersHandler,
			"db/users.go":   "package db\n\nimport \"acme.test/shop/base\"\n\ntype DB struct{ base.Store }\n\nfunc (d *DB) Find(q string) error { return nil }\n",
			"base/store.go": "package base\n\ntype Store struct{}\n\nfunc (s Store) Drop() error { return nil }\n",
		},
		entry: "web/h.go",
		sink:  "db/users.go",
	},
	{
		name: "go decorator that embeds the interface",
		files: map[string]string{
			"go.mod":   "module acme.test/shop\n",
			"web/h.go": goUsersHandler,
			"cache.go": "package shop\n\nimport \"acme.test/shop/web\"\n\ntype Cached struct{ web.Users }\n\nfunc (c Cached) Find(q string) error { return nil }\n",
		},
		entry: "web/h.go",
		sink:  "cache.go",
	},
	{
		name: "go implementation in the first of two build-tagged files",
		files: map[string]string{
			"go.mod":    "module acme.test/shop\n",
			"web/h.go":  goUsersHandler,
			"db/u_a.go": "package db\n\nfunc (d *DB) Find(q string) error { return nil }\n\nfunc (d *DB) Drop() error { return nil }\n",
			"db/u_b.go": "package db\n\nfunc (d *DB) Find(q string) error { return nil }\n",
		},
		entry: "web/h.go",
		sink:  "db/u_a.go",
	},
	{
		name: "kotlin implementation with an annotated constructor and an aliased interface",
		files: map[string]string{
			"web/Web.kt":   "package web\nimport svc.Users\n@RestController\nclass Web(val users: Users)\n",
			"svc/Users.kt": "package svc\ninterface Users\n",
			"db/Sql.kt":    "package db\nimport svc.Users as Port\n@Service\nclass Sql @Autowired internal constructor(private val db: Db) : Port {}\n",
		},
		entry: "web/Web.kt",
		sink:  "db/Sql.kt",
	},
	{
		name: "python generic class with an aliased base",
		files: map[string]string{
			"app/routes.py": "from app.ports import Repo\n\n@router.get(\"/i\")\ndef get(repo: Repo): return repo.find()\n",
			"app/ports.py":  "class Repo: pass\n",
			"app/db.py":     "from app.ports import Repo as Port\n\nclass Sql[T: list[int]](Port): pass\n",
		},
		entry: "app/routes.py",
		sink:  "app/db.py",
	},
	{
		name: "python package used by its full name",
		files: map[string]string{
			"app/routes.py":            "import app.services\n\n@router.get(\"/i\")\ndef get(): return app.services.find()\n",
			"app/services/__init__.py": "from .invoice import *\n",
			"app/services/invoice.py":  "def find(): pass\n",
		},
		entry: "app/routes.py",
		sink:  "app/services/invoice.py",
	},
	{
		name: "go interface of a package named v1",
		files: map[string]string{
			"go.mod":        "module acme.test/shop\n",
			"web/h.go":      "package web\n\nimport \"acme.test/shop/api/v1\"\n\ntype H struct{ users v1.Users }\n\nfunc (h *H) Get(w http.ResponseWriter, r *http.Request) { h.users.Find(\"\") }\n",
			"api/v1/api.go": "package v1\n\ntype Users interface{ Find(q string) error }\n",
			"db/u.go":       "package db\n\nfunc (d *DB) Find(q string) error { return nil }\n",
		},
		entry: "web/h.go",
		sink:  "db/u.go",
	},
	{
		name: "go store that embeds many",
		files: map[string]string{
			"go.mod":   "module acme.test/shop\n",
			"web/h.go": goUsersHandler,
			"db/all.go": "package db\n\ntype Store struct {\n\tA\n\tB\n\tC\n\tD\n\tE\n\tF\n\tG\n\tH\n\tI\n\tUsers\n\tOrders\n}\n" +
				"\ntype (\n\tA struct{}\n\tB struct{}\n\tC struct{}\n\tD struct{}\n\tE struct{}\n\tF struct{}\n\tG struct{}\n\tH struct{}\n\tI struct{}\n)\n",
			"db/orders.go": "package db\n\ntype Orders struct{}\n\nfunc (Orders) Drop() error { return nil }\n",
			"db/users.go":  "package db\n\ntype Users struct{}\n\nfunc (Users) Find(q string) error { return nil }\n",
		},
		entry: "web/h.go",
		sink:  "db/users.go",
	},
}

const goUsersHandler = "package web\n\ntype Users interface {\n\tFind(q string) error\n\tDrop() error\n}\n\nfunc (h *H) Get(w http.ResponseWriter, r *http.Request) { h.users.Find(\"\") }\n"

// TestNoLink: what only looks like a link is none.
func TestNoLink(t *testing.T) {
	for _, tc := range []struct {
		name     string
		files    map[string]string
		from, to string
	}{
		{
			name: "java type of the same name in another package",
			files: map[string]string{
				"a/Web.java":   "package a;\n@RestController\nclass Web { Users users; }\n",
				"b/Users.java": "package b;\nclass Users {}\n",
			},
			from: "a/Web.java", to: "b/Users.java",
		},
		{
			name: "java explicit import hides the package's own type",
			files: map[string]string{
				"a/Web.java":   "package a;\nimport b.Users;\n@RestController\nclass Web { Users users; }\n",
				"a/Users.java": "package a;\nclass Users {}\n",
				"b/Users.java": "package b;\nclass Users {}\n",
			},
			from: "a/Web.java", to: "a/Users.java",
		},
		{
			name: "java type argument is no supertype",
			files: map[string]string{
				"a/Web.java":  "package a;\n@RestController\nclass Web { User user; }\n",
				"a/User.java": "package a;\nclass User {}\n",
				"b/Map.java":  "package b;\nimport a.User;\nclass Map implements Mapper<User> {}\n",
			},
			from: "a/Web.java", to: "b/Map.java",
		},
		{
			name: "kotlin class without a body before another declaration",
			files: map[string]string{
				"a/Web.kt":   "package a\n@RestController\nclass Web(val users: Users)\n",
				"a/Users.kt": "package a\ninterface Users\n",
				"b/Two.kt":   "package b\nimport a.Users\nclass One(val n: Int)\nval users: Users = make()\n",
			},
			from: "a/Web.kt", to: "b/Two.kt",
		},
		{
			name: "go method with other parameters",
			files: map[string]string{
				"web/h.go": "package web\n\ntype Users interface{ Find(q string) error }\n\nfunc (h *H) Get(w http.ResponseWriter, r *http.Request) { h.users.Find(\"\") }\n",
				"db/u.go":  "package db\n\nfunc (d *DB) Find(ctx context.Context, q string) error { return nil }\n",
			},
			from: "web/h.go", to: "db/u.go",
		},
		{
			name: "go type with a part of the interface",
			files: map[string]string{
				"web/h.go": "package web\n\ntype Users interface {\n\tFind(q string) error\n\tDrop()\n}\n\nfunc (h *H) Get(w http.ResponseWriter, r *http.Request) { h.users.Find(\"\") }\n",
				"db/u.go":  "package db\n\nfunc (d *DB) Find(q string) error { return nil }\n",
			},
			from: "web/h.go", to: "db/u.go",
		},
		{
			name: "go implementation in another module when its own has one",
			files: map[string]string{
				"one/go.mod":   "module one\n",
				"one/web/h.go": "package web\n\ntype Users interface{ Find(q string) error }\n\nfunc (h *H) Get(w http.ResponseWriter, r *http.Request) { h.users.Find(\"\") }\n",
				"one/db/u.go":  "package db\n\nfunc (d *DB) Find(q string) error { return nil }\n",
				"two/go.mod":   "module two\n",
				"two/db/u.go":  "package db\n\nfunc (d *DB) Find(q string) error { return nil }\n",
			},
			from: "one/web/h.go", to: "two/db/u.go",
		},
		{
			name: "python name the importer does not use",
			files: map[string]string{
				"app/routes.py":            "from app.services import Invoices\n\n@router.get(\"/i\")\ndef get(): return Invoices()\n",
				"app/services/__init__.py": "from .invoice import Invoices\nfrom .mail import Mailer\n",
				"app/services/invoice.py":  "class Invoices: pass\n",
				"app/services/mail.py":     "class Mailer: pass\n",
			},
			from: "app/routes.py", to: "app/services/mail.py",
		},
		{
			name: "python logger every module has",
			files: map[string]string{
				"app/routes.py":            "from app.services import Invoices\n\nlogger = logging.getLogger(__name__)\n\n@router.get(\"/i\")\ndef get():\n    try:\n        return Invoices()\n    finally:\n        pass\n",
				"app/services/__init__.py": "from .invoice import Invoices\nfrom .mail import Mailer\n",
				"app/services/invoice.py":  "class Invoices: pass\n",
				"app/services/mail.py":     "logger = logging.getLogger(__name__)\ntry:\n    import x\nfinally:\n    pass\n",
			},
			from: "app/routes.py", to: "app/services/mail.py",
		},
		{
			name: "java nested type of a common name",
			files: map[string]string{
				"a/Web.java": "package a;\n@RestController\nclass Web { Object x = Foo.Builder(\"}\"); }\n",
				"a/Dto.java": "package a;\nclass Dto { /* } */ static class Builder {} }\n",
			},
			from: "a/Web.java", to: "a/Dto.java",
		},
		{
			name: "go names that only look like the package's",
			files: map[string]string{
				"web/h.go": "package web\n\ntype H struct{ status int }\n\nfunc (h *H) Delete(w http.ResponseWriter, r *http.Request) {\n\tconfig := 1\n\t_ = H{status: config}\n}\n",
				"web/a.go": "package web\n\nvar config, status, web int\n\nfunc Delete() {}\n",
			},
			from: "web/h.go", to: "web/a.go",
		},
		{
			name: "go blank identifier and init",
			files: map[string]string{
				"web/h.go": "package web\n\nfunc init() {}\n\nfunc (h *H) Get(w http.ResponseWriter, r *http.Request) { _ = r }\n",
				"web/a.go": "package web\n\nvar _ I = (*T)(nil)\n\nfunc init() {}\n",
			},
			from: "web/h.go", to: "web/a.go",
		},
		{
			name: "go method every other type has",
			files: map[string]string{
				"web/h.go": "package web\n\ntype closer interface{ Close() error }\n\nfunc (h *H) Get(w http.ResponseWriter, r *http.Request) { defer r.Body.Close() }\n",
				"a/a.go":   "package a\n\ntype A struct{}\n\nfunc (A) Close() error { return nil }\n\ntype B struct{}\n\nfunc (B) Close() error { return nil }\n\ntype C struct{}\n\nfunc (C) Close() error { return nil }\n",
				"b/b.go":   "package b\n\ntype A struct{}\n\nfunc (A) Close() error { return nil }\n\ntype B struct{}\n\nfunc (B) Close() error { return nil }\n",
			},
			from: "web/h.go", to: "a/a.go",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := mustOrder(t, tc.files)
			f, ok := p.File(tc.from)
			if _, held := p.File(tc.to); !ok || !held {
				t.Fatalf("plan lacks a file: %v", p.Paths())
			}
			if slices.Contains(f.Imports, tc.to) {
				t.Errorf("%s leads to %v, want no %s", tc.from, f.Imports, tc.to)
			}
		})
	}
}

// A base everything extends brings a few of its subtypes, one with a sink
// first.
func TestImplementationsBounded(t *testing.T) {
	files := map[string]string{
		"web/Web.java":  "package web;\nimport core.Job;\n@RestController\nclass Web { Job job; }\n",
		"core/Job.java": "package core;\npublic interface Job {}\n",
		"jobs/Z.java":   "package jobs;\nimport core.Job;\nclass Z implements Job { void run(String c) { Runtime.getRuntime().exec(c); } }\n",
	}
	for i := range maxImplementations + 3 {
		n := "J" + string(rune('A'+i))
		files["jobs/"+n+".java"] = "package jobs;\nimport core.Job;\nclass " + n + " implements Job {}\n"
	}
	f, _ := mustOrder(t, files).File("web/Web.java")
	want := []string{"core/Job.java", "jobs/JA.java", "jobs/JB.java", "jobs/JC.java", "jobs/Z.java"}
	if !slices.Equal(f.Imports, want) {
		t.Errorf("leads to %v, want %v", f.Imports, want)
	}
}

// A Go file that does not parse gives what it can, and no panic.
func TestParseGoBroken(t *testing.T) {
	const src = "package web\n\nimport \"x/y\"\n\ntype H struct{ y.Z }\n\ntype I interface{ Find(q string) error }\n\n" +
		"func (h *H) Get(a, b int) (c error) {\n\tfor k, v := range m { _ = T{k: v} }\n\treturn\n}\n"
	for i := range len(src) {
		parseGo([]byte(src[:i]))
		parseGo([]byte(src[:i] + "}{)(" + src[i:]))
	}
	if g := parseGo([]byte(src + "func (")); g.ifaces["I"] == nil || g.methods["H"] == nil {
		t.Errorf("a broken end loses what stands before it: %+v", g)
	}
}

// A service that asks who the user is stays behind the one controller it
// serves; a check many of them share goes first.
func TestOrderOwnAuthStays(t *testing.T) {
	files := map[string]string{
		"core/rights.py": "def has_permission(u): pass\n",
		"svc/invoice.py": "def is_owner(u, i): pass\n",
	}
	for _, n := range []string{"a", "b", "c"} {
		files["api/"+n+".py"] = "from core.rights import has_permission\n\n@router.get(\"/" + n + "\")\ndef get(): pass\n"
	}
	files["api/b.py"] = "from svc.invoice import is_owner\n" + files["api/b.py"]
	want := []string{"core/rights.py", "api/a.py", "api/b.py", "svc/invoice.py", "api/c.py"}
	if got := mustOrder(t, files).Paths(); !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}
}

// Files that decide on access come first, a bounded number of them: then the
// entry points, whatever else matches.
func TestOrderAuthFirst(t *testing.T) {
	const route = "@router.get(\"/o\")\ndef orders(): pass\n"
	got := mustOrder(t, map[string]string{
		"api/orders.py":   route,
		"core/rights.py":  "from core.users import load\n\ndef has_permission(user, order): return load(user)\n",
		"core/users.py":   "def load(u): pass\n",
		"aaa/helpers.py":  "def pad(s): return s\n",
		"svc/run.py":      "import subprocess\n",
		"web/session.go":  "package web\n\nimport \"github.com/coreos/go-oidc/v3/oidc\"\n\nvar _ oidc.IDToken\n",
		"web/Tokens.java": "package web;\nclass Tokens { JwtDecoder decoder; }\n",
	}).Paths()
	want := []string{"core/rights.py", "core/users.py", "web/Tokens.java", "web/session.go", "api/orders.py", "svc/run.py", "aaa/helpers.py"}
	if !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}

	many := map[string]string{"api/orders.py": route}
	for i := range maxAuthFirst + 5 {
		many["core/r"+string(rune('a'+i))+".py"] = "def is_admin(u): pass\n"
	}
	if at := slices.Index(mustOrder(t, many).Paths(), "api/orders.py"); at != maxAuthFirst {
		t.Errorf("the entry point is at %d, want %d", at, maxAuthFirst)
	}
}

// TestLinks: the file behind an entry point is read right after it, and a
// change to it alone brings the entry point back, in every language.
func TestLinks(t *testing.T) {
	for _, tc := range linkCases {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{}
			for p, body := range tc.files {
				files[p] = body
			}
			// Sorts before every file of the cases that has no link.
			files["aaa/unrelated.sql"] = "select 1;\n"
			p := mustOrder(t, files)

			paths := p.Paths()
			if at, other := slices.Index(paths, tc.sink), slices.Index(paths, "aaa/unrelated.sql"); at < 0 || at > other {
				t.Errorf("order = %v, want %s before the unrelated file", paths, tc.sink)
			}
			if got := p.Importers([]string{tc.sink}, 8, allBut(p, "")); !slices.Contains(got, tc.entry) {
				t.Errorf("Importers(%s) = %v, want %s", tc.sink, got, tc.entry)
			}
			if got := p.ImportsOf([]string{tc.entry}, MaxImportsPerEntry, allBut(p, "")); !slices.Contains(got, tc.sink) {
				t.Errorf("ImportsOf(%s) = %v, want %s", tc.entry, got, tc.sink)
			}
		})
	}
}
