package files

import (
	"testing"

	"github.com/trick77/maloney/internal/gitrepo"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		// source of the six ecosystems
		{"src/main/java/com/acme/UserController.java", ""},
		{"app/src/main/kotlin/Main.kt", ""},
		{"cmd/server/main.go", ""},
		{"src/app.ts", ""},
		{"src/App.tsx", ""},
		{"src/App.jsx", ""},
		{"src/server.mjs", ""},
		{"src/config.cjs", ""},
		{"app/views.py", ""},
		{"internal/store/store_test.go", ""},
		{"src/app/user.component.spec.ts", ""},
		// templates
		{"src/app/x.component.html", ""},
		{"src/index.html", ""},
		{"src/main/webapp/WEB-INF/views/user.jsp", ""},
		{"src/main/resources/templates/mail.ftl", ""},
		{"app/templates/base.html", ""},
		{"app/templates/page.j2", ""},
		// SQL, shell
		{"db/migrations/0001.sql", ""},
		{"scripts/deploy.sh", ""},
		// config
		{"package.json", ""},
		{"config/app.yml", ""},
		{"pyproject.toml", ""},
		{"src/main/resources/application-prod.yaml", ""},
		{"src/main/resources/application.properties", ""},
		{"proj/settings.py", ""},
		{"proj/settings_prod.py", ""},
		{".github/workflows/ci.yaml", ""},
		{".env", ""},
		{".env.production", ""},
		{"deploy/prod.env", ""},
		{"pom.xml", ""},
		{"src/main/webapp/WEB-INF/web.xml", ""},
		{"Dockerfile", ""},
		{"docker/Dockerfile.prod", ""},
		{"api.dockerfile", ""},
		{"Containerfile", ""},
		{"Jenkinsfile", ""},
		{"bitbucket-pipelines.yml", ""},
		{".gitlab-ci.yml", ""},
		{"nginx/nginx.conf", ""},
		{"deploy/sites-available/default", ""},
		{"go.mod", ""},
		{"requirements.txt", ""},
		{"requirements-dev.txt", ""},
		{".npmrc", ""},
		{"certs/server.key", ""},
		{"build.gradle", ""},
		// not regular is tested below
		// build and vendor directories
		{"dist/main.js", ReasonBuildDir},
		{"build/x.js", ReasonBuildDir},
		{"node_modules/a/index.js", ReasonBuildDir},
		{"web/node_modules/a/index.js", ReasonBuildDir},
		{"target/classes/App.java", ReasonBuildDir},
		{"out/x.js", ReasonBuildDir},
		{"vendor/github.com/x/y.go", ReasonBuildDir},
		{".venv/lib/x.py", ReasonBuildDir},
		{"venv/lib/x.py", ReasonBuildDir},
		{"app/__pycache__/x.py", ReasonBuildDir},
		{".gradle/x.properties", ReasonBuildDir},
		{".idea/workspace.xml", ReasonBuildDir},
		{"coverage/lcov.json", ReasonBuildDir},
		{".next/server/page.js", ReasonBuildDir},
		{".angular/cache/x.json", ReasonBuildDir},
		{"Build/x.js", ReasonBuildDir},
		{"dist/logo.png", ReasonBuildDir},
		// lockfiles
		{"package-lock.json", ReasonLockfile},
		{"web/yarn.lock", ReasonLockfile},
		{"pnpm-lock.yaml", ReasonLockfile},
		{"go.sum", ReasonLockfile},
		{"poetry.lock", ReasonLockfile},
		{"Pipfile.lock", ReasonLockfile},
		{"gradle.lockfile", ReasonLockfile},
		{"flake.lock", ReasonLockfile},
		// generated
		{"api/v1/user.pb.go", ReasonGenerated},
		{"internal/x_gen.go", ReasonGenerated},
		{"internal/zz_generated.deepcopy.go", ReasonGenerated},
		{"src/schema.gen.ts", ReasonGenerated},
		{"src/client.generated.ts", ReasonGenerated},
		{"api/generated/client.ts", ReasonGenerated},
		{"target2/generated-sources/X.java", ReasonGenerated},
		{"app/user_pb2.py", ReasonGenerated},
		{"static/app.min.js", ReasonGenerated},
		{"app.min.js", ReasonGenerated},
		{"static/app.min.css", ReasonGenerated},
		{"static/app.js.map", ReasonGenerated},
		{"static/vendor.bundle.js", ReasonGenerated},
		{"gradlew", ReasonGenerated},
		{"mvnw", ReasonGenerated},
		// binary and media
		{"logo.png", ReasonBinary},
		{"assets/Photo.JPG", ReasonBinary},
		{"icons/x.svg", ReasonBinary},
		{"lib/x.jar", ReasonBinary},
		{"keystore.jks", ReasonBinary},
		// docs
		{"README.md", ReasonDocs},
		{"docs/guide.rst", ReasonDocs},
		{"notes.txt", ReasonDocs},
		{"LICENSE", ReasonDocs},
		{"LICENSE.txt", ReasonDocs},
		{"docs/index.html", ReasonDocs},
		// unknown
		{"styles/app.css", ReasonUnknown},
		{"data/users.csv", ReasonUnknown},
		{"Rakefile", ReasonUnknown},
		{"CODEOWNERS", ReasonUnknown},
		{"e2e/trace.har", ReasonUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			got := Classify(gitrepo.Entry{Path: tc.path, Mode: "100644", Size: 10}, Layout{})
			if got != tc.want {
				t.Errorf("Classify(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func TestClassifyModeAndSize(t *testing.T) {
	cases := []struct {
		name string
		e    gitrepo.Entry
		want string
	}{
		{"symlink", gitrepo.Entry{Path: "a.go", Mode: "120000", Size: 5}, ReasonNotRegular},
		{"submodule", gitrepo.Entry{Path: "lib", Mode: "160000"}, ReasonNotRegular},
		{"executable", gitrepo.Entry{Path: "run.sh", Mode: "100755", Size: 5}, ""},
		{"empty", gitrepo.Entry{Path: "a/__init__.py", Mode: "100644"}, ReasonEmpty},
		{"at cap", gitrepo.Entry{Path: "a.go", Mode: "100644", Size: MaxFileSize}, ""},
		{"over cap", gitrepo.Entry{Path: "a.go", Mode: "100644", Size: MaxFileSize + 1}, ReasonTooLarge},
		// type beats size: a huge png is binary, not too large
		{"large png", gitrepo.Entry{Path: "a.png", Mode: "100644", Size: 5 * MaxFileSize}, ReasonBinary},
		{"newline in name", gitrepo.Entry{Path: "a\nb.go", Mode: "100644", Size: 5}, ""},
		{"non-utf8 name", gitrepo.Entry{Path: "a\xff.go", Mode: "100644", Size: 5}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.e, Layout{}); got != tc.want {
				t.Errorf("Classify(%+v) = %q, want %q", tc.e, got, tc.want)
			}
		})
	}
}

// Output directory names that hand-written packages use too are build
// output only at the root or beside a build manifest; the unambiguous ones
// are skipped at any depth.
func TestClassifyOutputDirsByLayout(t *testing.T) {
	tree := []string{
		"pom.xml",
		"module/pom.xml",
		"web/package.json",
		"src/main/java/com/acme/coverage/CoverageController.java",
		"internal/build/handler.go",
		"module/target/classes/X.class",
		"module/target/generated/App.java",
		"module/src/main/java/com/acme/target/Target.java",
		"dist/app.js",
		"web/dist/main.js",
		"web/src/out/render.ts",
		"web/src/node_modules/x/index.js",
		"pkg/vendor/x.go",
		"lib/__pycache__/x.py",
	}
	var entries []gitrepo.Entry
	for _, p := range tree {
		entries = append(entries, gitrepo.Entry{Path: p, Mode: "100644", Size: 10})
	}
	layout := NewLayout(entries)
	want := map[string]string{
		"src/main/java/com/acme/coverage/CoverageController.java": "",
		"internal/build/handler.go":                               "",
		"module/target/classes/X.class":                           ReasonBuildDir,
		"module/target/generated/App.java":                        ReasonBuildDir,
		"module/src/main/java/com/acme/target/Target.java":        "",
		"dist/app.js":                     ReasonBuildDir,
		"web/dist/main.js":                ReasonBuildDir,
		"web/src/out/render.ts":           "",
		"web/src/node_modules/x/index.js": ReasonBuildDir,
		"pkg/vendor/x.go":                 "",
		"lib/__pycache__/x.py":            ReasonBuildDir,
	}
	for _, e := range entries {
		w, ok := want[e.Path]
		if !ok {
			continue
		}
		if got := Classify(e, layout); got != w {
			t.Errorf("Classify(%q) = %q, want %q", e.Path, got, w)
		}
	}
}
