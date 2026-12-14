package gitrepo

import (
	"bytes"
	"compress/gzip"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const testToken = "s3cret-bearer-token-value"

// TestMain keeps the developer's git config, TLS overrides and a hook's
// repository variables (the pre-push gate runs these tests) out of every git
// here.
func TestMain(m *testing.M) {
	for _, v := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_CONFIG_COUNT",
		"GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_SSL_NO_VERIFY"} {
		_ = os.Unsetenv(v)
	}
	_ = os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	_ = os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	os.Exit(m.Run())
}

func gitBin(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git binary")
	}
	return bin
}

// git runs a fixture command and returns its trimmed stdout.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=gc.auto", "GIT_CONFIG_VALUE_0=0",
		"GIT_CONFIG_KEY_1=maintenance.auto", "GIT_CONFIG_VALUE_1=false")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// remote is a repository served by git http-backend, edited through a work
// tree beside it.
type remote struct {
	t    *testing.T
	work string
	bare string
	srv  *httptest.Server
	url  string
	// arrived gets a value when a fetch's upload-pack request reaches the
	// server.
	arrived chan struct{}
}

// newRemote serves a repository on branch main with one commit. With
// requireToken the server answers 401 to anything but the bearer token.
// With hold a fetch's upload-pack request is held until the client goes:
// that fetch ends only by being killed.
func newRemote(t *testing.T, requireToken, hold bool) *remote {
	t.Helper()
	return startRemote(t, requireToken, hold, httptest.NewServer)
}

// newTLSRemote is newRemote over https, with a certificate no trust store
// holds; caFile is it as PEM.
func newTLSRemote(t *testing.T, requireToken bool) (r *remote, caFile string) {
	t.Helper()
	r = startRemote(t, requireToken, false, func(h http.Handler) *httptest.Server {
		srv := httptest.NewUnstartedServer(h)
		// A refused certificate is what the tests are after, not news.
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		return srv
	})
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.srv.Certificate().Raw})
	if err := os.WriteFile(caFile, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return r, caFile
}

func startRemote(t *testing.T, requireToken, hold bool, serve func(http.Handler) *httptest.Server) *remote {
	t.Helper()
	bin := gitBin(t)
	root := t.TempDir()
	r := &remote{t: t, work: filepath.Join(root, "work"), bare: filepath.Join(root, "repo.git"),
		arrived: make(chan struct{}, 1)}
	git(t, root, "init", "-q", "--bare", "-b", "main", r.bare)
	git(t, root, "init", "-q", "-b", "main", r.work)
	r.commitFile("a.txt", []byte("first\n"))

	backend := &cgi.Handler{
		Path: bin,
		Args: []string{"http-backend"},
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull},
	}
	r.srv = serve(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if requireToken && req.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(w, "auth", http.StatusUnauthorized)
			return
		}
		if req.Method == http.MethodPost && isFetchRequest(t, req) {
			select {
			case r.arrived <- struct{}{}:
			default:
			}
			if hold {
				<-req.Context().Done()
				return
			}
		}
		backend.ServeHTTP(w, req)
	}))
	t.Cleanup(r.srv.Close)
	r.url = r.srv.URL + "/repo.git"
	return r
}

// isFetchRequest tells a fetch (protocol v2 "command=fetch", v0 "want")
// from a ref listing, and puts the body back for the backend.
func isFetchRequest(t *testing.T, req *http.Request) bool {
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

// commitFile commits body at name in the work tree and pushes main.
func (r *remote) commitFile(name string, body []byte) string {
	r.t.Helper()
	full := filepath.Join(r.work, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, body, 0o600); err != nil {
		r.t.Fatal(err)
	}
	git(r.t, r.work, "add", name)
	return r.commit()
}

// addEntry stages an entry no filesystem has to hold: a symlink, a
// submodule, a path with odd bytes. For a blob mode, body is written as the
// object first.
func (r *remote) addEntry(mode, path string, body []byte) {
	r.t.Helper()
	oid := ""
	if mode == "160000" {
		oid = git(r.t, r.work, "rev-parse", "HEAD")
	} else {
		tmp := filepath.Join(r.t.TempDir(), "blob")
		if err := os.WriteFile(tmp, body, 0o600); err != nil {
			r.t.Fatal(err)
		}
		oid = git(r.t, r.work, "hash-object", "-w", tmp)
	}
	git(r.t, r.work, "update-index", "--add", "--cacheinfo", mode+","+oid+","+path)
}

// commit commits what is staged and pushes main.
func (r *remote) commit() string {
	r.t.Helper()
	git(r.t, r.work, "commit", "-qm", "c")
	git(r.t, r.work, "push", "-q", "-f", r.bare, "main")
	return git(r.t, r.work, "rev-parse", "HEAD")
}

func newClient(t *testing.T) *Client {
	t.Helper()
	return New(gitBin(t), filepath.Join(t.TempDir(), "clones"), 1<<30)
}

var testRepo = Repo{Team: "team-a", Project: "PRJ", Slug: "repo"}
