package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

// orderCases is a repository example/app with a service behind its route, and
// the cases c makes of its commit.
func orderCases(t *testing.T, c func(commit string) []evals.Case) (src source, repo string) {
	t.Helper()
	gittest.Bin(t)
	base := t.TempDir()
	repo = filepath.Join(base, "example", "app")
	for name, body := range map[string]string{
		"web/routes.py": "from svc.pay import pay\n\n@router.get(\"/p\")\ndef get(): return pay()\n",
		"svc/pay.py":    "def pay(): pass\n",
		"z/other.py":    "x = 1\n",
	} {
		file := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gittest.Git(t, repo, "init", "--quiet")
	gittest.Git(t, repo, "add", ".")
	gittest.Git(t, repo, "commit", "--quiet", "-m", "one")
	cases := c(gittest.Git(t, repo, "rev-parse", "HEAD"))
	return source{git: base, cases: func(string) ([]evals.Case, error) { return cases, nil }}, repo
}

func flaw(name, commit string) evals.Case {
	return evals.Case{Name: name, Source: &evals.Source{Repo: "example/app", Commit: commit},
		Expected: []evals.Expectation{{File: "svc/pay.py", Lines: [2]int{1, 1}, Related: []string{"web/routes.py"}}}}
}

func TestOrder(t *testing.T) {
	src, repo := orderCases(t, func(head string) []evals.Case {
		return []evals.Case{flaw("app-flaw", head), {Name: "app-flaw-fixed", Source: &evals.Source{Repo: "example/app", Commit: head}}}
	})
	clones := t.TempDir()
	const want = "app-flaw: chunk 1, file 2 of 3, 1 of 1 related beside it\n" +
		"read 1 of 1, together with every related file 1 of 1, 0 without an answer\n"
	for _, run := range []string{"cloned", "from the clone"} {
		var out, errs bytes.Buffer
		if code := dispatch(t.Context(), []string{"order", "-clones", clones}, &out, &errs, src); code != 0 || out.String() != want {
			t.Errorf("%s: exit %d, %q %s", run, code, &out, &errs)
		}
		// The second run must not need the repository.
		if err := os.RemoveAll(repo); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOrder_namesWhatItCannotFetch(t *testing.T) {
	src, _ := orderCases(t, func(head string) []evals.Case {
		return []evals.Case{flaw("gone", commit), flaw("there", head)}
	})
	var out, errs bytes.Buffer
	code := dispatch(t.Context(), []string{"order", "-clones", t.TempDir()}, &out, &errs, src)
	if code != 1 || !strings.Contains(out.String(), "gone: git fetch") || !strings.Contains(out.String(), "there: chunk 1") ||
		!strings.Contains(out.String(), "read 1 of 1, together with every related file 1 of 1, 1 without") {
		t.Errorf("exit %d: %s%s", code, &out, &errs)
	}
}

// Locks a killed run left must not fail the next one, nor a GIT_DIR of the
// caller's be taken for the clone.
func TestOrder_locksAndGitDir(t *testing.T) {
	src, _ := orderCases(t, func(head string) []evals.Case { return []evals.Case{flaw("app-flaw", head)} })
	clones, mine := t.TempDir(), t.TempDir()
	dir := filepath.Join(clones, "evals", "example", "app.git")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, lock := range []string{"shallow.lock", "config.lock"} {
		if err := os.WriteFile(filepath.Join(dir, lock), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gittest.Git(t, mine, "init", "--quiet")
	t.Setenv("GIT_DIR", filepath.Join(mine, ".git"))
	var out, errs bytes.Buffer
	if code := dispatch(t.Context(), []string{"order", "-clones", clones}, &out, &errs, src); code != 0 {
		t.Errorf("exit %d: %s%s", code, &out, &errs)
	}
	if bare := gittest.Git(t, mine, "config", "core.bare"); bare != "false" {
		t.Errorf("the caller's repository was changed: core.bare = %s", bare)
	}
}

func TestOrder_badUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"-clones", "x", "more"}, {"-clones", "x", "-max-chunks", "0"}, {"-nope"}} {
		var errs bytes.Buffer
		if code := dispatch(t.Context(), append([]string{"order"}, args...), &errs, &errs, source{}); code != 2 || errs.Len() == 0 {
			t.Errorf("%v: exit %d: %s", args, code, &errs)
		}
	}
}
