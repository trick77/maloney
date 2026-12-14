package files

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	const (
		ctrl = "src/main/java/com/acme/user/UserController.java"
		svc  = "src/main/java/com/acme/user/service/UserService.java"
		repo = "src/main/java/com/acme/user/repo/UserRepository.java"
	)
	java := mustOrder(t, javaFixture.files)
	ts := mustOrder(t, tsjsFixture.files)
	py := mustOrder(t, map[string]string{
		"a/views.py": "from b.perm import check_owner\n\ndef check_owner(u):\n    pass\n",
		"a/local.py": "def check_owner(u):\n    pass\n",
		"b/perm.py":  "def check_owner(u):\n    pass\n",
		"c/x.py":     "def check_owner(u):\n    pass\n",
	})
	cases := []struct {
		name  string
		plan  *Plan
		names []string
		from  string
		want  []string
	}{
		{"class by basename", java, []string{"UserRepository"}, svc, []string{repo}},
		{"basename with extension", java, []string{"UserRepository.java"}, ctrl, []string{repo}},
		{"method symbol", java, []string{"find"}, ctrl, []string{svc}},
		{"qualified symbol", java, []string{"UserService.find"}, ctrl, []string{svc}},
		{"exact path", ts, []string{"src/users/users.service.ts"}, "src/main.ts", []string{"src/users/users.service.ts"}},
		{"path suffix", ts, []string{"users/users.repository.ts"}, "src/main.ts", []string{"src/users/users.repository.ts"}},
		{"path without extension", ts, []string{"users/users.service"}, "src/main.ts", []string{"src/users/users.service.ts"}},
		{"relative to from", ts, []string{"../users/users.repository"}, "src/legacy/app.js", []string{"src/users/users.repository.ts"}},
		{"relative exact", ts, []string{"../users/users.repository.ts"}, "src/legacy/app.js", []string{"src/users/users.repository.ts"}},
		{"directory index", ts, []string{"legacy/db"}, "src/main.ts", []string{"src/legacy/db/index.js"}},
		{"relative escaping the root", ts, []string{"../../../etc/passwd"}, "src/legacy/app.js", []string{}},
		{"dotted basename", ts, []string{"users.service"}, "src/users/users.controller.ts", []string{"src/users/users.service.ts"}},
		{"js class symbol", ts, []string{"UsersRepository"}, "src/main.ts", []string{"src/users/users.repository.ts"}},
		{"quoted, dot-slash, line reference", ts, []string{" `./src/users/users.service.ts:12` "}, "src/main.ts", []string{"src/users/users.service.ts"}},
		{"call parens", py, []string{"check_owner()"}, "c/x.py", []string{"a/local.py", "a/views.py", "b/perm.py"}},
		{"imported, then same directory, then anywhere; never from", py, []string{"check_owner"}, "a/views.py", []string{"b/perm.py", "a/local.py", "c/x.py"}},
		{"better tier first", java, []string{"find", "UserController"}, repo, []string{ctrl, svc}},
		{"duplicates collapse", java, []string{"UserService", "UserService.java", "find"}, ctrl, []string{svc}},
		{"unknown", java, []string{"NoSuchThing", "no/such/path.java"}, ctrl, []string{}},
		{"traversal and absolute paths are only compared", java, []string{"../../etc/passwd", "/etc/passwd", "~/.ssh/id_rsa"}, ctrl, []string{}},
		{"control characters and empty refused", java, []string{"User\nRepository", "", "  ", ".", "\x00"}, ctrl, []string{}},
		{"over-long refused", java, []string{strings.Repeat("A", maxNameLen+1)}, ctrl, []string{}},
		{"from outside the plan", java, []string{"UserRepository"}, "nowhere.java", []string{repo}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.plan.Resolve(tc.names, tc.from); !slices.Equal(got, tc.want) {
				t.Errorf("Resolve(%q, %q) = %q, want %q", tc.names, tc.from, got, tc.want)
			}
		})
	}
}

func TestResolveBounds(t *testing.T) {
	files := map[string]string{}
	for i := range MaxResolved + 5 {
		files[fmt.Sprintf("m%02d.py", i)] = "def run():\n    pass\n"
	}
	plan := mustOrder(t, files)
	got := plan.Resolve([]string{"run"}, "")
	if len(got) != MaxResolved || got[0] != "m00.py" {
		t.Errorf("Resolve = %q", got)
	}

	names := make([]string, maxNames+1)
	for i := range names {
		names[i] = "nothing"
	}
	names[maxNames] = "m03"
	if got := plan.Resolve(names, ""); len(got) != 0 {
		t.Errorf("name past the cap resolved: %q", got)
	}
}

func mustOrder(t *testing.T, files map[string]string) *Plan {
	t.Helper()
	plan, err := Order(t.Context(), &fakeSource{files: files})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}
