package gitrepo

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"
)

const oddPath = "dir/odd\nname\xff.txt"

func TestFetch_headListRead(t *testing.T) {
	// Given: a token-guarded remote holding a file, an executable, a big
	// file, a symlink, a submodule and a path with a newline and a non-UTF-8
	// byte.
	rem := newRemote(t, true, false)
	git(t, rem.Work, "add", "a.txt")
	rem.AddEntry("100755", "run.sh", []byte("#!/bin/sh\n"))
	rem.AddEntry("100644", "big.txt", bytes.Repeat([]byte("x"), 5000))
	rem.AddEntry("120000", "link", []byte("a.txt"))
	rem.AddEntry("160000", "sub", nil)
	rem.AddEntry("100644", oddPath, []byte("odd\n"))
	want := rem.Commit()
	c := newClient(t)
	ctx := waittest.Context(t)

	// When
	sha, _, err := c.Fetch(ctx, testRepo, rem.URL, "Bearer "+testToken, "main")

	// Then
	if err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	if sha != want {
		t.Fatalf("Fetch() = %s, want %s", sha, want)
	}
	if head, err := c.Head(ctx, testRepo); err != nil || head != want {
		t.Fatalf("Head() = %s, %v; want %s", head, err, want)
	}
	dir := filepath.Join(c.root, "team-a", "PRJ", "repo.git")
	assertNoCheckout(t, dir)

	tree, err := c.Open(ctx, testRepo, sha)
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	defer func() { _ = tree.Close() }()
	modes := map[string]Entry{}
	for _, e := range tree.Entries() {
		modes[e.Path] = e
	}
	for path, mode := range map[string]string{
		"a.txt": "100644", "run.sh": "100755", "big.txt": "100644",
		"link": "120000", "sub": "160000", oddPath: "100644",
	} {
		if modes[path].Mode != mode {
			t.Errorf("entry %q mode = %q, want %s", path, modes[path].Mode, mode)
		}
	}
	if len(modes) != 6 {
		t.Errorf("Entries() = %d entries, want 6: %v", len(modes), modes)
	}
	if modes["big.txt"].Size != 5000 || modes["sub"].Size != 0 || modes["link"].Regular() || !modes["run.sh"].Regular() {
		t.Errorf("entries = %+v, want sizes and regularity from the listing", modes)
	}

	for path, body := range map[string]string{"a.txt": "first\n", oddPath: "odd\n", "run.sh": "#!/bin/sh\n"} {
		got, err := tree.Read(ctx, path, 1<<20)
		if err != nil || string(got) != body {
			t.Errorf("Read(%q) = %q, %v; want %q", path, got, err, body)
		}
	}
	for path, wantErr := range map[string]error{
		"link": ErrNotFile, "sub": ErrNotFile, "nope": ErrNoEntry, "big.txt": ErrFileTooLarge,
	} {
		if _, err := tree.Read(ctx, path, 4096); !errors.Is(err, wantErr) {
			t.Errorf("Read(%q) err = %v, want %v", path, err, wantErr)
		}
	}
	// The refusals left the stream in step.
	if got, err := tree.Read(ctx, "big.txt", 5000); err != nil || len(got) != 5000 {
		t.Errorf("Read(big.txt) at its size = %d bytes, %v; want 5000", len(got), err)
	}
}

// assertNoCheckout: a bare repository with no hooks; nothing of the scanned
// tree as a file on disk.
func assertNoCheckout(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, "hooks")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("hooks dir: err = %v, want none", err)
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		if name := d.Name(); name == "a.txt" || name == "link" || name == "run.sh" || d.Type()&fs.ModeSymlink != 0 {
			t.Errorf("checked-out entry on disk: %s", p)
		}
		return nil
	})
}

func TestFetch_refetchFollowsTheBranch(t *testing.T) {
	// Given: a clone at the first commit, then the branch moves
	rem := newRemote(t, false, false)
	c := newClient(t)
	ctx := waittest.Context(t)
	first, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")
	if err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	second := rem.CommitFile("b.txt", []byte("second\n"))

	// When
	got, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")

	// Then
	if err != nil || got != second || got == first {
		t.Fatalf("refetch = %s, %v; want %s", got, err, second)
	}
	if head, err := c.Head(ctx, testRepo); err != nil || head != second {
		t.Errorf("Head() = %s, %v; want %s", head, err, second)
	}
	tree, err := c.Open(ctx, testRepo, second)
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	defer func() { _ = tree.Close() }()
	if body, err := tree.Read(ctx, "b.txt", 100); err != nil || string(body) != "second\n" {
		t.Errorf("Read(b.txt) = %q, %v", body, err)
	}
}

// moveNoise commits fresh bytes that do not compress over noise.bin: every
// commit leaves the previous one's blob unreachable.
func moveNoise(rem *remote, n int) string {
	noise := make([]byte, n)
	_, _ = rand.Read(noise)
	return rem.CommitFile("noise.bin", noise)
}

func TestFetch_refetchPrunesTheOldCommit(t *testing.T) {
	// Given: a clone of 64 KiB of noise, a watcher that never looks and a
	// bound that never trips
	rem := newRemote(t, false, false)
	moveNoise(rem, 64<<10)
	c := newClient(t)
	c.poll = time.Hour
	ctx := waittest.Context(t)
	if _, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	dir := filepath.Join(c.root, "team-a", "PRJ", "repo.git")
	first, err := dirSize(dir)
	if err != nil {
		t.Fatal(err)
	}

	// When: the branch moves to new noise five times, each refetched
	for i := range 5 {
		want := moveNoise(rem, 64<<10)
		got, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")
		if err != nil || got != want {
			t.Fatalf("refetch %d = %s, %v; want %s", i, got, err, want)
		}

		// Then: the clone holds one commit's worth, not one per fetch
		size, err := dirSize(dir)
		if err != nil {
			t.Fatal(err)
		}
		if size > first+first/2 {
			t.Fatalf("refetch %d: clone is %d bytes, first fetch %d: old objects kept", i, size, first)
		}
	}
	tree, err := c.Open(ctx, testRepo, git(t, rem.Work, "rev-parse", "HEAD"))
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	defer func() { _ = tree.Close() }()
	if _, err := tree.Read(ctx, "noise.bin", 1<<20); err != nil {
		t.Errorf("Read(noise.bin) err = %v", err)
	}
}

func TestFetch_tightBoundHoldsOverRefetches(t *testing.T) {
	// Given: a clone whose fresh state fits a bound that two commits' noise
	// do not, and a watcher looking every millisecond
	rem := newRemote(t, false, false)
	moveNoise(rem, 128<<10)
	c := newClient(t)
	ctx := waittest.Context(t)
	if _, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	first, err := dirSize(filepath.Join(c.root, "team-a", "PRJ", "repo.git"))
	if err != nil {
		t.Fatal(err)
	}
	c.maxBytes = first + first/2
	c.poll = time.Millisecond

	// When / Then: no refetch is over the bound
	for i := range 5 {
		want := moveNoise(rem, 128<<10)
		if got, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err != nil || got != want {
			t.Fatalf("refetch %d = %s, %v; want %s", i, got, err, want)
		}
	}
}

func TestDirSize_linkedFileCountsOnce(t *testing.T) {
	// Given: one file under two names, as git leaves an object between the
	// link to its final name and the unlink of the temporary one
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tmp_obj"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "ab"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "tmp_obj"), filepath.Join(dir, "ab", "cdef")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other"), make([]byte, 100), 0o600); err != nil {
		t.Fatal(err)
	}

	// When
	got, err := dirSize(dir)

	// Then
	if err != nil || got != 4196 {
		t.Fatalf("dirSize() = %d, %v; want 4196", got, err)
	}
}

func TestFetch_refetchOverTheBoundStartsFromScratch(t *testing.T) {
	// Given: git behind a wrapper that logs every command and skips gc, so
	// a refetch keeps the old pack beside the new one
	rem := newRemote(t, false, false)
	moveNoise(rem, 128<<10)
	c := newClient(t)
	c.poll = time.Hour
	bin := t.TempDir()
	argvLog := filepath.Join(bin, "argv")
	wrapper := filepath.Join(bin, "git")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + argvLog + "'\n" +
		"for a in \"$@\"; do [ \"$a\" = gc ] && exit 0; done\nexec '" + c.git + "' \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	c.git = wrapper
	ctx := waittest.Context(t)
	if _, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	first, err := dirSize(filepath.Join(c.root, "team-a", "PRJ", "repo.git"))
	if err != nil {
		t.Fatal(err)
	}
	c.maxBytes = first + first/2
	want := moveNoise(rem, 128<<10)

	// When
	got, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")

	// Then: old and new pack were over the bound, the fresh clone is not
	if err != nil || got != want {
		t.Fatalf("refetch = %s, %v; want %s", got, err, want)
	}
	argv, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(argv), " init --quiet --bare "); n != 2 {
		t.Errorf("%d inits, want 2: the first fetch and the retry from scratch\n%s", n, argv)
	}
}

func TestFetch_staleLockClearsOnTheNextFailure(t *testing.T) {
	// Given: a clone a crash left a lock file in, and the branch moved
	rem := newRemote(t, false, false)
	c := newClient(t)
	ctx := waittest.Context(t)
	if _, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	lock := filepath.Join(c.root, "team-a", "PRJ", "repo.git", "shallow.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	second := rem.CommitFile("b.txt", []byte("second\n"))

	// When: the first fetch trips over the lock
	if _, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err == nil {
		t.Fatal("Fetch() over a stale lock err = nil")
	}

	// Then: the one after starts clean
	if got, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err != nil || got != second {
		t.Fatalf("Fetch() = %s, %v; want %s", got, err, second)
	}
}

func TestFetch_relativeRoot(t *testing.T) {
	rem := newRemote(t, false, false)
	t.Chdir(t.TempDir())
	c := New(gitBin(t), "clones", 1<<30)
	ctx := waittest.Context(t)

	sha, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")
	if err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	if head, err := c.Head(ctx, testRepo); err != nil || head != sha {
		t.Errorf("Head() = %s, %v; want %s", head, err, sha)
	}
}

func TestClones_listsTheTeamsCloneDirectories(t *testing.T) {
	c := newClient(t)
	for _, p := range []string{"t1/OPS/a.git", "t1/OPS/b.git", "t1/PRJ/c.git", "t1/PRJ/stray", "t2/OPS/x.git"} {
		if err := os.MkdirAll(filepath.Join(c.root, p), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(c.root, "t1", "PRJ", "file.git"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := c.Clones("t1")
	if err != nil {
		t.Fatal(err)
	}
	want := []Repo{{"t1", "OPS", "a"}, {"t1", "OPS", "b"}, {"t1", "PRJ", "c"}}
	if !slices.Equal(got, want) {
		t.Errorf("Clones(t1) = %v, want %v", got, want)
	}
	if got, err := c.Clones("t3"); err != nil || len(got) != 0 {
		t.Errorf("Clones(t3) = %v, %v; want none", got, err)
	}
	if _, err := c.Clones(".."); err == nil {
		t.Error("Clones(..) err = nil")
	}
}

func TestFetch_stat(t *testing.T) {
	// Given: an incompressible file, so the clone is at least its size
	rem := newRemote(t, false, false)
	noise := make([]byte, 64<<10)
	_, _ = rand.Read(noise)
	rem.CommitFile("noise.bin", noise)
	c := newClient(t)
	ctx := waittest.Context(t)

	// When
	_, ok, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")
	if err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	c.maxBytes = 16 << 10
	_, big, bigErr := c.Fetch(ctx, testRepo, rem.URL, "", "main")
	_, gone, goneErr := c.Fetch(ctx, testRepo, rem.URL, "", "nope")

	// Then
	if ok.Duration <= 0 || ok.SizeBytes < int64(len(noise)) {
		t.Errorf("stat = %+v, want a duration and at least %d bytes", ok, len(noise))
	}
	if !errors.Is(bigErr, ErrTooLarge) || big.Duration <= 0 || big.SizeBytes != 0 {
		t.Errorf("over the bound = %+v, %v; want a duration, no size", big, bigErr)
	}
	if !errors.Is(goneErr, ErrBranchNotFound) || gone.Duration <= 0 || gone.SizeBytes != 0 {
		t.Errorf("missing branch = %+v, %v; want a duration, no size", gone, goneErr)
	}
}

func TestFetch_missingBranch(t *testing.T) {
	rem := newRemote(t, false, false)
	c := newClient(t)

	_, _, err := c.Fetch(waittest.Context(t), testRepo, rem.URL, "", "nope")

	if !errors.Is(err, ErrBranchNotFound) {
		t.Fatalf("Fetch() err = %v, want ErrBranchNotFound", err)
	}
}

func TestFetch_watcherKillsAFetchOverTheBound(t *testing.T) {
	// Given: a server that never answers the fetch, so it ends only by being
	// killed, and a bound the empty repository is already over.
	rem := newRemote(t, false, true)
	c := newClient(t)
	c.maxBytes = 1
	c.poll = time.Millisecond
	ctx := waittest.Context(t)

	// When
	_, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")

	// Then
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Fetch() err = %v, want ErrTooLarge", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("hang guard expired: %v", ctx.Err())
	}
	assertGone(t, c)
}

func TestFetch_overTheBoundOnceDone(t *testing.T) {
	// Given: 64 KiB that do not compress, a 16 KiB bound and a watcher that
	// never gets to look.
	rem := newRemote(t, false, false)
	noise := make([]byte, 64<<10)
	_, _ = rand.Read(noise)
	rem.CommitFile("noise.bin", noise)
	c := newClient(t)
	c.maxBytes = 16 << 10
	c.poll = time.Hour

	// When
	_, _, err := c.Fetch(waittest.Context(t), testRepo, rem.URL, "", "main")

	// Then
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Fetch() err = %v, want ErrTooLarge", err)
	}
	assertGone(t, c)
}

func TestFetch_cancelKillsGit(t *testing.T) {
	// Given: a fetch the server holds
	rem := newRemote(t, false, true)
	c := newClient(t)
	ctx, cancel := context.WithCancel(waittest.Context(t))
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")
		done <- err
	}()
	waittest.Recv(t, "fetch request at the server", rem.Arrived)

	// When
	cancel()

	// Then
	if err := waittest.Recv(t, "fetch to end", done); !errors.Is(err, context.Canceled) {
		t.Fatalf("Fetch() err = %v, want context.Canceled", err)
	}
	assertGone(t, c)
}

func assertGone(t *testing.T, c *Client) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(c.root, "team-a", "PRJ", "repo.git")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("clone dir: err = %v, want it removed", err)
	}
	if _, err := c.Head(waittest.Context(t), testRepo); !errors.Is(err, ErrNoClone) {
		t.Errorf("Head() err = %v, want ErrNoClone", err)
	}
}

func TestFetch_tokenStaysOutOfArgvFilesAndErrors(t *testing.T) {
	// Given: git behind a wrapper that records every argument it is given
	rem := newRemote(t, true, false)
	c := newClient(t)
	bin := t.TempDir()
	argvLog := filepath.Join(bin, "argv")
	wrapper := filepath.Join(bin, "git")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '" + argvLog + "'\nexec '" + c.git + "' \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	c.git = wrapper
	ctx := waittest.Context(t)

	// When
	sha, _, err := c.Fetch(ctx, testRepo, rem.URL, "Bearer "+testToken, "main")
	if err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	tree, err := c.Open(ctx, testRepo, sha)
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	_ = tree.Close()

	// Then
	argv, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(argv, []byte("fetch")) || bytes.Contains(argv, []byte(testToken)) {
		t.Errorf("argv log = %q, want fetch recorded and no token", argv)
	}
	dir := filepath.Join(c.root, "team-a", "PRJ", "repo.git")
	if _, err := os.Stat(filepath.Join(dir, "config")); err != nil {
		t.Fatalf("config: %v", err)
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if body, _ := os.ReadFile(p); bytes.Contains(body, []byte(testToken)) {
			t.Errorf("token stored in %s", p)
		}
		return nil
	})

	// And a refused token: an error, without the token in it.
	wrong := "wrong-" + testToken
	if _, _, err := c.Fetch(ctx, testRepo, rem.URL, "Bearer "+wrong, "main"); err == nil || strings.Contains(err.Error(), wrong) {
		t.Errorf("Fetch(wrong token) err = %v, want a failure without the token", err)
	}
	if _, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err == nil {
		t.Error("Fetch(no token) err = nil, want the server's refusal")
	}
}

// envWrapper puts git behind a script that logs, per command, the
// GIT_SSL_CAINFO it was started with and its arguments.
func envWrapper(t *testing.T, c *Client) (envLog string) {
	t.Helper()
	bin := t.TempDir()
	envLog = filepath.Join(bin, "env")
	wrapper := filepath.Join(bin, "git")
	script := "#!/bin/sh\nprintf '%s|%s\\n' \"${GIT_SSL_CAINFO-unset}\" \"$*\" >> '" + envLog + "'\nexec '" + c.git + "' \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	c.git = wrapper
	return envLog
}

// remoteCAInfo is the GIT_SSL_CAINFO each logged ls-remote and fetch ran
// with, failing when either is missing.
func remoteCAInfo(t *testing.T, envLog string) []string {
	t.Helper()
	body, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	seen := map[string]bool{}
	for line := range strings.Lines(string(body)) {
		caInfo, args, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "|")
		for _, sub := range []string{" ls-remote ", " fetch "} {
			if strings.Contains(" "+args+" ", sub) {
				seen[sub] = true
				got = append(got, caInfo)
			}
		}
	}
	if !seen[" ls-remote "] || !seen[" fetch "] {
		t.Fatalf("log = %q, want an ls-remote and a fetch", body)
	}
	return got
}

func TestFetch_caFileInTheRemoteCommandsEnv(t *testing.T) {
	// Given: a client with a CA file, behind the logging wrapper
	rem := newRemote(t, false, false)
	c := newClient(t).WithCAFile("/etc/ssl/corp-ca.pem")
	envLog := envWrapper(t, c)

	// When: an http remote, which git reads no CA file for
	if _, _, err := c.Fetch(waittest.Context(t), testRepo, rem.URL, "", "main"); err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}

	// Then
	for _, got := range remoteCAInfo(t, envLog) {
		if got != "/etc/ssl/corp-ca.pem" {
			t.Errorf("remote command GIT_SSL_CAINFO = %q, want the CA file", got)
		}
	}
}

func TestFetch_relativeCAFileReachesGitAbsolute(t *testing.T) {
	// Given: a CA file named relative to the process's working directory,
	// which is not the directory git runs in
	rem := newRemote(t, false, false)
	t.Chdir(t.TempDir())
	if err := os.WriteFile("ca.pem", []byte("unused over http\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t).WithCAFile("ca.pem")
	envLog := envWrapper(t, c)

	// When
	if _, _, err := c.Fetch(waittest.Context(t), testRepo, rem.URL, "", "main"); err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}

	// Then
	want := filepath.Join(wd, "ca.pem")
	for _, got := range remoteCAInfo(t, envLog) {
		if got != want {
			t.Errorf("remote command GIT_SSL_CAINFO = %q, want %q", got, want)
		}
	}
}

func TestFetch_noCAFileKeepsTheProcessEnv(t *testing.T) {
	// Given: a process that carries its own GIT_SSL_CAINFO, and a client
	// without a CA file
	t.Setenv("GIT_SSL_CAINFO", "/from/the/process.pem")
	rem := newRemote(t, false, false)
	c := newClient(t).WithCAFile("")
	envLog := envWrapper(t, c)

	// When
	if _, _, err := c.Fetch(waittest.Context(t), testRepo, rem.URL, "", "main"); err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}

	// Then
	for _, got := range remoteCAInfo(t, envLog) {
		if got != "/from/the/process.pem" {
			t.Errorf("remote command GIT_SSL_CAINFO = %q, want the process's own", got)
		}
	}
}

func TestFetch_httpsTrustsTheCAFile(t *testing.T) {
	// Given: a token-guarded https remote whose certificate only caFile holds
	rem, caFile := newTLSRemote(t, true)
	want := git(t, rem.Work, "rev-parse", "HEAD")
	ctx := waittest.Context(t)

	// When / Then: without the CA file git refuses the certificate, says
	// nothing of the token and leaves no clone behind
	c := newClient(t)
	_, _, err := c.Fetch(ctx, testRepo, rem.URL, "Bearer "+testToken, "main")
	if err == nil {
		t.Fatal("Fetch() without the CA file err = nil, want a certificate failure")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Errorf("Fetch() err = %v, holds the token", err)
	}
	assertGone(t, c)

	// When / Then: with it the fetch goes through
	sha, _, err := c.WithCAFile(caFile).Fetch(ctx, testRepo, rem.URL, "Bearer "+testToken, "main")
	if err != nil || sha != want {
		t.Fatalf("Fetch() with the CA file = %s, %v; want %s", sha, err, want)
	}
}

func TestFetch_basicHeaderStaysOutOfErrors(t *testing.T) {
	// Given: a git that fails quoting the header it was handed, whole and the
	// credential on its own
	const credential = "eC1hY2Nlc3MtdG9rZW46czNjcmV0"
	bin := filepath.Join(t.TempDir(), "git")
	script := "#!/bin/sh\necho \"refused '$GIT_CONFIG_VALUE_0'\" >&2\necho \"decoded ${GIT_CONFIG_VALUE_0##* }\" >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	c := New(bin, filepath.Join(t.TempDir(), "clones"), 1<<30)

	// When
	_, _, err := c.Fetch(waittest.Context(t), testRepo, "https://h/x.git", "Basic "+credential, "main")

	// Then
	if err == nil {
		t.Fatal("Fetch() err = nil, want git's failure")
	}
	if !strings.Contains(err.Error(), "refused 'Authorization: REDACTED'") || !strings.Contains(err.Error(), "decoded REDACTED") {
		t.Errorf("Fetch() err = %v, want git's text with the header redacted", err)
	}
	if strings.Contains(err.Error(), credential) || strings.Contains(err.Error(), "Basic") {
		t.Errorf("Fetch() err = %v, holds the header", err)
	}
}

func TestRedact(t *testing.T) {
	for _, header := range []string{"Bearer tok123", "Basic tok123", "tok123"} {
		got := redact("fatal: header 'Authorization: "+header+"' refused, tok123", header)
		if got != "fatal: header 'Authorization: REDACTED' refused, REDACTED" {
			t.Errorf("redact(%q) = %q", header, got)
		}
	}
	for _, header := range []string{"", "Bearer "} {
		if got := redact("as is", header); got != "as is" {
			t.Errorf("redact(%q) = %q", header, got)
		}
	}
}

func TestHeaderEnv_appendsAfterTheProcessEntries(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "2")

	got := strings.Join(headerEnv("Basic tok"), "\n")

	want := "GIT_CONFIG_COUNT=3\nGIT_CONFIG_KEY_2=http.extraHeader\nGIT_CONFIG_VALUE_2=Authorization: Basic tok"
	if got != want {
		t.Errorf("headerEnv() = %q, want %q", got, want)
	}
	if headerEnv("") != nil {
		t.Error("headerEnv(\"\") != nil")
	}
}

func TestRefusesWhatIsNotAPlainSegment(t *testing.T) {
	c := New("git-not-run", t.TempDir(), 1)
	ctx := t.Context()
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "-x", "a\x00b"} {
		for _, r := range []Repo{
			{Team: bad, Project: "p", Slug: "s"},
			{Team: "t", Project: bad, Slug: "s"},
			{Team: "t", Project: "p", Slug: bad},
		} {
			if err := c.Remove(r); err == nil {
				t.Errorf("Remove(%q) err = nil", r)
			}
			if _, err := c.Head(ctx, r); err == nil {
				t.Errorf("Head(%q) err = nil", r)
			}
			if _, err := c.Open(ctx, r, strings.Repeat("a", 40)); err == nil {
				t.Errorf("Open(%q) err = nil", r)
			}
			if _, _, err := c.Fetch(ctx, r, "https://h/x.git", "", "main"); err == nil {
				t.Errorf("Fetch(%q) err = nil", r)
			}
		}
	}
	// A personal project key is a plain segment.
	if err := checkSegment("~jdoe"); err != nil {
		t.Errorf("checkSegment(~jdoe) = %v", err)
	}
}

func TestFetch_refusesBadInput(t *testing.T) {
	c := New("git-not-run", t.TempDir(), 1)
	for name, call := range map[string][3]string{
		"ssh url":        {"ssh://git@h/x.git", "", "main"},
		"file path":      {"/srv/x.git", "", "main"},
		"userinfo":       {"https://u:p@h/x.git", "", "main"},
		"branch colon":   {"https://h/x.git", "", "a:b"},
		"branch option":  {"https://h/x.git", "", "-b"},
		"empty branch":   {"https://h/x.git", "", ""},
		"header newline": {"https://h/x.git", "a\nb", "main"},
	} {
		if _, _, err := c.Fetch(t.Context(), testRepo, call[0], call[1], call[2]); err == nil {
			t.Errorf("%s: Fetch() err = nil", name)
		}
	}
}

func TestHead_noClone(t *testing.T) {
	c := newClient(t)
	ctx := waittest.Context(t)
	if _, err := c.Head(ctx, testRepo); !errors.Is(err, ErrNoClone) {
		t.Errorf("Head(missing) err = %v, want ErrNoClone", err)
	}
	// A repository whose first fetch never finished.
	dir := filepath.Join(c.root, "team-a", "PRJ", "repo.git")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "-q", "--bare", dir)
	if _, err := c.Head(ctx, testRepo); !errors.Is(err, ErrNoClone) {
		t.Errorf("Head(no ref) err = %v, want ErrNoClone", err)
	}
	if _, err := c.Open(ctx, Repo{Team: "x", Project: "y", Slug: "z"}, strings.Repeat("a", 40)); !errors.Is(err, ErrNoClone) {
		t.Errorf("Open(missing) err = %v, want ErrNoClone", err)
	}
	if _, err := c.Open(ctx, testRepo, strings.Repeat("a", 40)); err == nil {
		t.Error("Open(unknown commit) err = nil")
	}
	if _, err := c.Open(ctx, testRepo, "HEAD"); err == nil {
		t.Error("Open(HEAD) err = nil, want a full object id required")
	}
}

func TestRemove(t *testing.T) {
	rem := newRemote(t, false, false)
	c := newClient(t)
	ctx := waittest.Context(t)
	if _, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main"); err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}

	if err := c.Remove(testRepo); err != nil {
		t.Fatalf("Remove() err = %v", err)
	}

	assertGone(t, c)
	if err := c.Remove(testRepo); err != nil {
		t.Errorf("Remove(again) err = %v, want nil", err)
	}
}

func TestTree_closedOrCancelled(t *testing.T) {
	rem := newRemote(t, false, false)
	c := newClient(t)
	ctx := waittest.Context(t)
	sha, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")
	if err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	tree, err := c.Open(ctx, testRepo, sha)
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := tree.Read(cancelled, "a.txt", 100); !errors.Is(err, context.Canceled) {
		t.Errorf("Read(cancelled) err = %v, want context.Canceled", err)
	}
	if err := tree.Close(); err != nil {
		t.Errorf("Close() err = %v", err)
	}
	if err := tree.Close(); err != nil {
		t.Errorf("Close(again) err = %v", err)
	}
	if _, err := tree.Read(ctx, "a.txt", 100); !errors.Is(err, ErrReaderBroken) {
		t.Errorf("Read(closed) err = %v, want ErrReaderBroken", err)
	}
}

func TestTree_brokenStreamStaysBroken(t *testing.T) {
	// Given: a reader whose git has died under it
	rem := newRemote(t, false, false)
	c := newClient(t)
	ctx := waittest.Context(t)
	sha, _, err := c.Fetch(ctx, testRepo, rem.URL, "", "main")
	if err != nil {
		t.Fatalf("Fetch() err = %v", err)
	}
	tree, err := c.Open(ctx, testRepo, sha)
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	defer func() { _ = tree.Close() }()
	if err := killGroup(tree.cmd); err != nil {
		t.Fatal(err)
	}

	// When / Then: the first read fails on the stream, every later one at once
	for range 2 {
		if _, err := tree.Read(ctx, "a.txt", 100); !errors.Is(err, errBroken) || !errors.Is(err, ErrReaderBroken) {
			t.Errorf("Read() err = %v, want errBroken, an ErrReaderBroken", err)
		}
	}
}

func TestParseTree_refusesWhatItCannotRead(t *testing.T) {
	for _, rec := range []string{"no tab here", "100644 blob abc\tpath", "100644 blob abc x\tpath"} {
		if _, err := parseTree([]byte(rec + "\x00")); err == nil {
			t.Errorf("parseTree(%q) err = nil", rec)
		}
	}
}
