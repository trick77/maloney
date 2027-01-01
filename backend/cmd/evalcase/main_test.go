package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/trick77/maloney/internal/evals"
)

const (
	commit  = "1111111111111111111111111111111111111111"
	content = "<a href=\"x\">\r\n\tif a && b {\n"
)

// github serves files by their path, without the leading slash.
func github(t *testing.T, files map[string]string) source {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return source{base: srv.URL, client: srv.Client()}
}

func fetchArgs(out string, more ...string) []string {
	return append([]string{"fetch", "-repo", "example/app", "-commit", commit, "-name", "app-flaw",
		"-advisory", "GHSA-xxxx-xxxx-0001", "-licence", "MIT", "-severity", "high", "-out", out}, more...)
}

func TestFetch_writesASkeleton(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := github(t, map[string]string{"example/app/" + commit + "/a/[id] #1.ts": content})
	var errs bytes.Buffer
	if code := dispatch(t.Context(), fetchArgs(dir, "a/[id] #1.ts"), &errs, &errs, src); code != 0 {
		t.Fatalf("exit %d: %s", code, &errs)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "app-flaw.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c evals.Case
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	want := evals.Source{Advisory: "GHSA-xxxx-xxxx-0001", Repo: "example/app", Commit: commit, Licence: "MIT", Severity: "high"}
	if c.Name != "app-flaw" || c.Source == nil || *c.Source != want || c.Description != "" || len(c.Expected) != 0 {
		t.Errorf("skeleton %+v, source %+v", c, c.Source)
	}
	if len(c.Files) != 1 || c.Files[0] != (evals.File{Path: "a/[id] #1.ts", Content: content}) {
		t.Errorf("files %+v", c.Files)
	}

	if code := dispatch(t.Context(), fetchArgs(dir, "a/[id] #1.ts"), &errs, &errs, src); code != 1 {
		t.Errorf("a second fetch: exit %d, want 1", code)
	}
	if again, err := os.ReadFile(filepath.Join(dir, "app-flaw.json")); err != nil || !bytes.Equal(raw, again) {
		t.Errorf("the case was overwritten: %v", err)
	}
}

func TestFetch_writesNothingWithoutAFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := github(t, map[string]string{
		"example/app/" + commit + "/a.ts":  content,
		"example/app/" + commit + "/b.bin": "\xff\xfe",
	})
	for _, missing := range []string{"gone.ts", "b.bin"} {
		var errs bytes.Buffer
		if code := dispatch(t.Context(), fetchArgs(dir, "a.ts", missing), &errs, &errs, src); code != 1 || !strings.Contains(errs.String(), missing) {
			t.Errorf("%s: exit %d: %s", missing, code, &errs)
		}
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
}

func TestDispatch_badUsageAsksNothing(t *testing.T) {
	t.Parallel()
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"no command":         {},
		"unknown command":    {"push"},
		"unknown flag":       {"check", "-x"},
		"check with a path":  {"check", "a.ts"},
		"no file":            fetchArgs(dir),
		"no out":             fetchArgs("", "a.ts"),
		"path out of it":     fetchArgs(dir, "../a.ts"),
		"absolute path":      fetchArgs(dir, "/a.ts"),
		"path twice":         fetchArgs(dir, "a.ts", "a.ts"),
		"name is a path":     fetchArgs(dir, "-name", "../app", "a.ts"),
		"short commit":       fetchArgs(dir, "-commit", "1111111", "a.ts"),
		"other licence":      fetchArgs(dir, "-licence", "GPL-3.0", "a.ts"),
		"fixed without name": fetchArgs(dir, "-fixed", "a.ts"),
	} {
		var errs bytes.Buffer
		if code := dispatch(t.Context(), args, &errs, &errs, source{base: srv.URL, client: srv.Client()}); code != 2 || errs.Len() == 0 {
			t.Errorf("%s: exit %d: %s", name, code, &errs)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("%d requests", n)
	}
}

// realDir are the real cases of the evals' own tests, and the files they are of.
func realDir(t *testing.T) (dir string, files map[string]string) {
	t.Helper()
	dir = filepath.Join("..", "..", "internal", "evals", "testdata", "real")
	cases, err := evals.ReadCases(os.DirFS(dir), "*.json", evals.SetReal)
	if err != nil || len(cases) == 0 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	files = map[string]string{}
	for _, c := range cases {
		for _, f := range c.Files {
			files[c.Source.Repo+"/"+c.Source.Commit+"/"+f.Path] = f.Content
		}
	}
	return dir, files
}

func TestCheck(t *testing.T) {
	t.Parallel()
	const changed = "example/app/1111111111111111111111111111111111111111/app/exports.py"
	for _, tc := range []struct {
		name   string
		mutate func(map[string]string)
		want   int
		says   string
	}{
		{"equal", func(map[string]string) {}, 0, ", 0 not as in"},
		{"one byte more", func(f map[string]string) { f[changed] += "\n" }, 1, "export-download: app/exports.py: differs"},
		{"gone", func(f map[string]string) { delete(f, changed) }, 1, "export-download: app/exports.py: 404"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir, files := realDir(t)
			if _, ok := files[changed]; !ok {
				t.Fatalf("no %s", changed)
			}
			tc.mutate(files)
			var out, errs bytes.Buffer
			if code := dispatch(t.Context(), []string{"check", "-dir", dir}, &out, &errs, github(t, files)); code != tc.want {
				t.Errorf("exit %d, want %d: %s", code, tc.want, &errs)
			}
			if !strings.Contains(out.String(), tc.says) {
				t.Errorf("says %q, want %q", &out, tc.says)
			}
		})
	}
}

func TestCheck_noCases(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if code := dispatch(t.Context(), []string{"check", "-dir", t.TempDir()}, &out, &out, source{}); code != 1 {
		t.Errorf("exit %d, want 1: %s", code, &out)
	}
}

func TestFile_retriesOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		answers []int
		asked   int32
		ok      bool
	}{
		{"server error", []int{502, 200}, 2, true},
		{"rate limit", []int{429, 200}, 2, true},
		{"twice", []int{503, 503, 200}, 2, false},
		{"not found", []int{404, 200}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var asked atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.answers[asked.Add(1)-1])
				_, _ = w.Write([]byte("x"))
			}))
			t.Cleanup(srv.Close)
			b, err := source{base: srv.URL, client: srv.Client()}.file(t.Context(), "example/app", commit, "a.ts")
			if n := asked.Load(); n != tc.asked || (err == nil) != tc.ok || tc.ok && string(b) != "x" {
				t.Errorf("%d requests, %q, %v", n, b, err)
			}
		})
	}
}
