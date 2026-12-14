// Package gittest serves fixture repositories over git's smart HTTP protocol
// (git http-backend behind httptest), for tests that fetch with gitrepo.
package gittest

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi" //nolint:gosec // G504: test fixture serving git http-backend on loopback; httpoxy is fixed since Go 1.6.3
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Isolate keeps the developer's git config, TLS overrides and a hook's
// repository variables (the pre-push gate runs the tests) out of every git
// the process starts. Call it from TestMain, before m.Run.
func Isolate() {
	for _, v := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_CONFIG_COUNT",
		"GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_SSL_NO_VERIFY"} {
		_ = os.Unsetenv(v)
	}
	_ = os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	_ = os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

// Bin is the git binary; the test is skipped without one.
func Bin(t testing.TB) string {
	t.Helper()
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git binary")
	}
	return bin
}

// Git runs a fixture command in dir and returns its trimmed stdout.
func Git(t testing.TB, dir string, args ...string) string {
	t.Helper()
	out, err := Run("git", dir, nil, nil, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Run is Git without a test: git (bin) in dir with stdin and env added to
// the fixture identity, its trimmed stdout, or an error carrying stderr.
func Run(bin, dir string, stdin []byte, env []string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...) //nolint:gosec // fixture: argv without a shell, from the caller itself
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0",
		"GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=false")
	cmd.Env = append(cmd.Env, env...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %v: %w: %s", args, err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// Backend is git http-backend serving every repository under root, with
// the handler mounted at prefix ("" or "/scm"): <prefix>/<dir>/<repo>.git.
func Backend(bin, root, prefix string) http.Handler {
	return &cgi.Handler{
		Path: bin,
		Root: prefix,
		Args: []string{"http-backend"},
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull},
	}
}

// Remote is a bare repository served by git http-backend, edited through a
// work tree beside it.
type Remote struct {
	t    testing.TB
	Work string
	Bare string
	Srv  *httptest.Server
	// URL is the repository's clone URL.
	URL string
	// Arrived gets a value when a fetch's upload-pack request reaches the
	// server.
	Arrived chan struct{}
}

// Options shape a Remote.
type Options struct {
	// Token, when set, makes the server answer 401 to anything but this
	// bearer token.
	Token string
	// Hold keeps a fetch's upload-pack request until the client goes: that
	// fetch ends only by being killed.
	Hold bool
	// Serve starts the server; nil is httptest.NewServer.
	Serve func(http.Handler) *httptest.Server
}

// Serve starts a remote with an empty branch main: no commit yet.
func Serve(t testing.TB, opt Options) *Remote {
	t.Helper()
	bin := Bin(t)
	root := t.TempDir()
	r := &Remote{t: t, Work: filepath.Join(root, "work"), Bare: filepath.Join(root, "repo.git"),
		Arrived: make(chan struct{}, 1)}
	Git(t, root, "init", "-q", "--bare", "-b", "main", r.Bare)
	Git(t, root, "init", "-q", "-b", "main", r.Work)

	backend := Backend(bin, root, "")
	serve := opt.Serve
	if serve == nil {
		serve = httptest.NewServer
	}
	r.Srv = serve(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if opt.Token != "" && req.Header.Get("Authorization") != "Bearer "+opt.Token {
			http.Error(w, "auth", http.StatusUnauthorized)
			return
		}
		if req.Method == http.MethodPost && isFetchRequest(t, req) {
			select {
			case r.Arrived <- struct{}{}:
			default:
			}
			if opt.Hold {
				<-req.Context().Done()
				return
			}
		}
		backend.ServeHTTP(w, req)
	}))
	t.Cleanup(r.Srv.Close)
	r.URL = r.Srv.URL + "/repo.git"
	return r
}

// isFetchRequest tells a fetch (protocol v2 "command=fetch", v0 "want")
// from a ref listing, and puts the body back for the backend.
func isFetchRequest(t testing.TB, req *http.Request) bool {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Errorf("read request: %v", err)
		return false
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	plain := body
	if req.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err == nil {
			plain, _ = io.ReadAll(zr)
		}
	}
	return bytes.Contains(plain, []byte("command=fetch")) || bytes.Contains(plain, []byte("want "))
}

// Stage writes body at name in the work tree and stages it, without
// committing.
func (r *Remote) Stage(name string, body []byte) {
	r.t.Helper()
	full := filepath.Join(r.Work, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, body, 0o600); err != nil {
		r.t.Fatal(err)
	}
	Git(r.t, r.Work, "add", name)
}

// CommitFile commits body at name in the work tree and pushes main.
func (r *Remote) CommitFile(name string, body []byte) string {
	r.t.Helper()
	r.Stage(name, body)
	return r.Commit()
}

// AddEntry stages an entry no filesystem has to hold: a symlink, a
// submodule, a path with odd bytes. For a blob mode, body is written as the
// object first.
func (r *Remote) AddEntry(mode, path string, body []byte) {
	r.t.Helper()
	oid := ""
	if mode == "160000" {
		oid = Git(r.t, r.Work, "rev-parse", "HEAD")
	} else {
		tmp := filepath.Join(r.t.TempDir(), "blob")
		if err := os.WriteFile(tmp, body, 0o600); err != nil {
			r.t.Fatal(err)
		}
		oid = Git(r.t, r.Work, "hash-object", "-w", tmp)
	}
	Git(r.t, r.Work, "update-index", "--add", "--cacheinfo", mode+","+oid+","+path)
}

// Commit commits what is staged, pushes main and returns the commit.
func (r *Remote) Commit() string {
	r.t.Helper()
	Git(r.t, r.Work, "commit", "-qm", "c")
	Git(r.t, r.Work, "push", "-q", "-f", r.Bare, "main")
	return Git(r.t, r.Work, "rev-parse", "HEAD")
}
