package gitrepo

import (
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

const testToken = "s3cret-bearer-token-value"

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

func gitBin(t *testing.T) string {
	t.Helper()
	return gittest.Bin(t)
}

// git runs a fixture command and returns its trimmed stdout.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gittest.Git(t, dir, args...)
}

type remote = gittest.Remote

// newRemote serves a repository on branch main with one commit. With
// requireToken the server answers 401 to anything but the bearer token.
// With hold a fetch's upload-pack request is held until the client goes:
// that fetch ends only by being killed.
func newRemote(t *testing.T, requireToken, hold bool) *remote {
	t.Helper()
	return startRemote(t, requireToken, hold, nil)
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
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.Srv.Certificate().Raw})
	if err := os.WriteFile(caFile, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return r, caFile
}

func startRemote(t *testing.T, requireToken, hold bool, serve func(http.Handler) *httptest.Server) *remote {
	t.Helper()
	opt := gittest.Options{Hold: hold, Serve: serve}
	if requireToken {
		opt.Token = testToken
	}
	r := gittest.Serve(t, opt)
	r.CommitFile("a.txt", []byte("first\n"))
	return r
}

func newClient(t *testing.T) *Client {
	t.Helper()
	return New(gitBin(t), filepath.Join(t.TempDir(), "clones"), 1<<30)
}

var testRepo = Repo{Team: "team-a", Project: "PRJ", Slug: "repo"}
