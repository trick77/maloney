package files

import (
	"slices"
	"testing"
)

func TestImports(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		from  string
		want  []string
	}{
		{
			name: "java wildcard and nested class across source roots",
			files: map[string]string{
				"core/src/main/java/a/b/X.java": "package a.b;\nclass X {}",
				"core/src/main/java/a/b/Y.kt":   "package a.b\nclass Y",
				"core/src/main/java/a/b/z.xml":  "<x/>",
				"web/src/main/java/a/c/Z.java":  "package a.c;\nclass Z { class Inner {} }",
				"web/src/main/java/w/W.java":    "package w;\nimport a.b.*;\nimport a.c.Z.Inner;\nimport java.util.List;\nclass W {}",
			},
			from: "web/src/main/java/w/W.java",
			want: []string{"core/src/main/java/a/b/X.java", "core/src/main/java/a/b/Y.kt", "web/src/main/java/a/c/Z.java"},
		},
		{
			name: "java suffix match on a segment boundary",
			files: map[string]string{
				"src/xa/b/C.java": "class C {}",
				"src/a/b/C.java":  "class C {}",
				"src/m/M.java":    "import a.b.C;\nclass M {}",
			},
			from: "src/m/M.java",
			want: []string{"src/a/b/C.java"},
		},
		{
			name: "kotlin import without semicolon",
			files: map[string]string{
				"src/a/Repo.kt":    "class Repo",
				"src/b/Service.kt": "import a.Repo as R\nclass Service",
			},
			from: "src/b/Service.kt",
			want: []string{"src/a/Repo.kt"},
		},
		{
			name: "jsp page import",
			files: map[string]string{
				"src/main/java/a/Util.java":  "class Util {}",
				"src/main/java/a/Other.java": "class Other {}",
				"src/main/webapp/index.jsp":  `<%@ page import="a.Util, a.Other" %><%= request.getParameter("q") %>`,
			},
			from: "src/main/webapp/index.jsp",
			want: []string{"src/main/java/a/Other.java", "src/main/java/a/Util.java"},
		},
		{
			name: "go nested module wins by longest prefix, single import form",
			files: map[string]string{
				"go.mod":              "module example.com/root\n",
				"tools/go.mod":        "module example.com/root/tools\n",
				"tools/gen/gen.go":    "package gen\n",
				"tools/gen/doc.go":    "package gen\n",
				"tools/gen/x_test.go": "package gen\n",
				"lib/lib.go":          "package lib\n",
				"main.go":             "package main\n\nimport \"example.com/root/tools/gen\"\nimport l \"example.com/root/lib\"\nimport \"example.com/rootless\"\n",
			},
			from: "main.go",
			want: []string{"lib/lib.go", "tools/gen/doc.go", "tools/gen/gen.go"},
		},
		{
			name: "go module root package",
			files: map[string]string{
				"go.mod":     "module example.com/m\n",
				"m.go":       "package m\n",
				"cmd/x/x.go": "package main\n\nimport (\n\tm \"example.com/m\"\n)\n",
			},
			from: "cmd/x/x.go",
			want: []string{"m.go"},
		},
		{
			name: "js index, require, dynamic import, re-export, escaping root",
			files: map[string]string{
				"src/lib/index.ts": "export {}",
				"src/a.mjs":        "export {}",
				"src/b.jsx":        "export {}",
				"src/c.ts":         "export {}",
				"src/style.css":    "x{}",
				"src/main.js": "const l = require('./lib');\nconst a = await import('./a');\nexport * from './b';\nimport './style.css';\n" +
					"import c from './c.js';\nimport x from '../../outside';\nimport y from 'lodash';\n",
			},
			from: "src/main.js",
			want: []string{"src/a.mjs", "src/b.jsx", "src/c.ts", "src/lib/index.ts"},
		},
		{
			name: "js aliases and baseUrl imports under the nearest package.json",
			files: map[string]string{
				"web/package.json":         "{}",
				"web/src/api/client.ts":    "export {}",
				"web/lib/util.ts":          "export {}",
				"web/src/app/x.service.ts": "export {}",
				"web/src/pages/P.tsx": "import a from '@/api/client';\nimport u from '~/lib/util';\nimport s from 'src/app/x.service';\n" +
					"import r from 'rxjs/operators';\nimport n from '@scope/pkg/sub';\n",
			},
			from: "web/src/pages/P.tsx",
			want: []string{"web/lib/util.ts", "web/src/api/client.ts", "web/src/app/x.service.ts"},
		},
		{
			name: "angular templateUrl is exact",
			files: map[string]string{
				"a/x.component.html": "<p></p>",
				"a/x.component.ts":   "@Component({ templateUrl: './x.component.html', styleUrls: ['./x.css'] })\nexport class X {}",
				"a/y.component.ts":   "@Component({ templateUrl: './missing' })\nexport class Y {}",
			},
			from: "a/x.component.ts",
			want: []string{"a/x.component.html"},
		},
		{
			name: "python absolute from a src layout and stdlib shadowing",
			files: map[string]string{
				"src/shop/__init__.py": "x = 1",
				"src/shop/models.py":   "x = 1",
				"lib/json.py":          "x = 1",
				"scripts/seed.py":      "import json, os\nimport shop.models as m\nfrom shop import (\n    models,\n    views,\n)\n",
			},
			from: "scripts/seed.py",
			want: []string{"src/shop/__init__.py", "src/shop/models.py"},
		},
		{
			name: "python package with an empty __init__ still yields its submodules",
			files: map[string]string{
				"src/shop/__init__.py": "",
				"src/shop/models.py":   "x = 1",
				"scripts/seed.py":      "from shop import models\nimport shop\n",
			},
			from: "scripts/seed.py",
			want: []string{"src/shop/models.py"},
		},
		{
			name: "python relative package import falls back to __init__",
			files: map[string]string{
				"pkg/__init__.py":    "helper = 1",
				"pkg/sub/mod.py":     "from .. import helper\nfrom .sibling import *\n",
				"pkg/sub/sibling.py": "x = 1",
			},
			from: "pkg/sub/mod.py",
			want: []string{"pkg/__init__.py", "pkg/sub/sibling.py"},
		},
		{
			name: "python import from the file's own directory",
			files: map[string]string{
				"scripts/helpers.py": "x = 1",
				"scripts/run.py":     "import helpers\nfrom helpers import x\n",
			},
			from: "scripts/run.py",
			want: []string{"scripts/helpers.py"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := Order(t.Context(), &fakeSource{files: tc.files})
			if err != nil {
				t.Fatal(err)
			}
			f, ok := plan.File(tc.from)
			if !ok {
				t.Fatalf("%s not scanned: %v", tc.from, plan.Skipped)
			}
			if !slices.Equal(f.Imports, tc.want) {
				t.Errorf("imports %q, want %q", f.Imports, tc.want)
			}
		})
	}
}
