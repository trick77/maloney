// Package gitrepo is maloney's one use of git: a shallow, single-branch fetch
// into a bare repository, read back object by object. It drives the git
// binary. No checkout is ever made: the files of a scanned repository are
// attacker-influenced, and nothing of them may land on disk as a path or a
// symlink.
package gitrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrBranchNotFound is a branch the remote does not have.
var ErrBranchNotFound = errors.New("branch not found on the remote")

// ErrTooLarge is a repository over the size bound. Its directory is gone.
var ErrTooLarge = errors.New("repository over the clone size bound")

// ErrNoClone is a repository with no fetched commit on disk: never fetched,
// removed, or a volume that came back empty.
var ErrNoClone = errors.New("no clone on disk")

// headRef is the one ref a clone holds, whatever branch was fetched into it:
// Head needs no branch name, and a force-push upstream is a plain update.
const headRef = "refs/heads/scan"

const (
	// defaultPoll is how often a running fetch's directory is measured.
	defaultPoll = 250 * time.Millisecond
	// waitDelay bounds the wait for git's pipes after it was killed or has
	// exited: a child still holding stderr must not hang the caller.
	waitDelay = 10 * time.Second
)

// Client fetches into and reads from bare repositories under root.
type Client struct {
	git      string
	root     string
	maxBytes int64
	// caFile is the PEM bundle git trusts for https remotes, "" for git's
	// own store.
	caFile string
	// poll is the size watcher's interval; tests shorten or lengthen it.
	poll time.Duration
}

// WithCAFile makes every git process that talks to a remote trust the PEM
// bundle at path in place of git's own store: git ignores SSL_CERT_FILE and
// reads GIT_SSL_CAINFO. "" leaves git's environment as it is.
//
// A relative path is made absolute against the process's working directory,
// where the boot check opened it: git runs in root, and would resolve it
// there. Should the working directory be unknowable, the path stays as given,
// as New keeps root.
func (c *Client) WithCAFile(path string) *Client {
	if path != "" {
		if abs, err := filepath.Abs(path); err == nil {
			path = abs
		}
	}
	c.caFile = path
	return c
}

// remoteEnv is what a command that reaches the remote gets on top of the
// process environment.
func (c *Client) remoteEnv(authHeader string) []string {
	env := headerEnv(authHeader)
	if c.caFile != "" {
		env = append(env, "GIT_SSL_CAINFO="+c.caFile)
	}
	return env
}

// New builds a Client. gitBin is the git binary, root the directory every
// clone lives under (<DataDir>/clones), maxBytes the largest a clone may
// grow to on disk.
func New(gitBin, root string, maxBytes int64) *Client {
	// Absolute: git runs in root and is handed paths under it, which a
	// relative root would resolve twice; safe.directory matches only an
	// absolute path.
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	return &Client{git: gitBin, root: root, maxBytes: maxBytes, poll: defaultPoll}
}

// Repo names one clone: <root>/<Team>/<Project>/<Slug>.git. Each part is a
// single path segment.
type Repo struct {
	Team, Project, Slug string
}

func (r Repo) String() string { return r.Team + "/" + r.Project + "/" + r.Slug }

// dir is the clone's directory, refusing any part that is not a plain
// segment: the result is handed to os.RemoveAll.
func (c *Client) dir(r Repo) (string, error) {
	for _, s := range []string{r.Team, r.Project, r.Slug} {
		if err := checkSegment(s); err != nil {
			return "", err
		}
	}
	return filepath.Join(c.root, r.Team, r.Project, r.Slug+".git"), nil
}

// checkSegment refuses what could leave its directory or read as an option.
// A blacklist, not a format: a forge's personal project keys may start with ~.
func checkSegment(s string) error {
	if s == "" || s == "." || s == ".." || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "/\\\x00") {
		return fmt.Errorf("path segment %q: not a plain name", s)
	}
	return nil
}

// checkURL accepts an http(s) URL without userinfo: the credential travels in
// a header, and a URL never holds one.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("clone URL %q: not an http(s) URL", raw)
	}
	if u.User != nil {
		return errors.New("clone URL carries userinfo")
	}
	return nil
}

// checkBranch refuses a name that would break the refspec or read as an
// option. git refuses the rest of what a ref name cannot hold.
func checkBranch(b string) error {
	if b == "" || strings.HasPrefix(b, "-") || strings.ContainsAny(b, ":*?[\\^~ \t\r\n\x00") {
		return fmt.Errorf("branch %q: not a branch name", b)
	}
	return nil
}

// FetchStat is what one Fetch cost: the wall time of the whole call, set on
// an error too, and the clone's size once pruned, 0 when the fetch failed.
type FetchStat struct {
	Duration  time.Duration
	SizeBytes int64
}

// Fetch brings branch at depth 1 into r's bare repository, creating it on
// first use, and returns the commit the branch is at. A later fetch updates
// the same repository. authHeader is the whole value of the Authorization
// header git sends ("Bearer x", "Basic y"), "" for none.
//
// The directory is measured while git runs: past maxBytes the fetch is
// killed, the directory removed and ErrTooLarge returned; likewise when it
// is over once git is done. A fetch that fails for any other reason (ctx,
// network) removes the directory too: a killed git leaves lock files behind,
// and so does a crash of maloney mid-fetch, which the next failure clears.
//
// After each fetch the objects the old commit left behind are pruned before
// the size is judged: gc is off for every command, and a clone would
// otherwise grow by a pack per refetch until it is over the bound. A refetch
// into an existing clone still holds the old packs while the new one
// arrives; when it ends over the bound, the clone is removed and fetched once
// from scratch, and only that result counts.
func (c *Client) Fetch(ctx context.Context, r Repo, cloneURL, authHeader, branch string) (commit string, st FetchStat, err error) {
	start := time.Now()
	commit, size, err := c.fetch(ctx, r, cloneURL, authHeader, branch)
	return commit, FetchStat{Duration: time.Since(start), SizeBytes: size}, err
}

// fetch is Fetch untimed, with the clone's size; 0 on an error.
func (c *Client) fetch(ctx context.Context, r Repo, cloneURL, authHeader, branch string) (string, int64, error) {
	dir, err := c.dir(r)
	if err != nil {
		return "", 0, err
	}
	if err := checkURL(cloneURL); err != nil {
		return "", 0, err
	}
	if err := checkBranch(branch); err != nil {
		return "", 0, err
	}
	if strings.ContainsAny(authHeader, "\r\n\x00") {
		return "", 0, errors.New("authorization header holds a line break or NUL")
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return "", 0, fmt.Errorf("create clone directory: %w", err)
	}
	env := c.remoteEnv(authHeader)

	// ls-remote --exit-code exits 2 when nothing matches: the missing branch
	// told by status, not by git's wording.
	if _, err := c.run(ctx, "", env, authHeader, "ls-remote", "--exit-code", cloneURL, "refs/heads/"+branch); err != nil {
		if exitCode(err) == 2 {
			return "", 0, fmt.Errorf("%s: %q: %w", r, branch, ErrBranchNotFound)
		}
		return "", 0, fmt.Errorf("fetch %s: %w", r, err)
	}

	_, statErr := os.Stat(filepath.Join(dir, "HEAD"))
	size, err := c.fetchInto(ctx, r, dir, env, cloneURL, authHeader, branch)
	if statErr == nil && errors.Is(err, ErrTooLarge) {
		// A refetch measures the old packs beside the new one; fetchInto
		// removed the clone, so this one starts from init.
		size, err = c.fetchInto(ctx, r, dir, env, cloneURL, authHeader, branch)
	}
	if err != nil {
		return "", 0, err
	}
	commit, err := c.Head(ctx, r)
	if err != nil {
		return "", 0, err
	}
	return commit, size, nil
}

// fetchInto is one fetch into dir, from init when it holds no repository,
// pruned and measured once git is done; it returns that size. Any failure
// removes dir.
func (c *Client) fetchInto(ctx context.Context, r Repo, dir string, env []string, cloneURL, authHeader, branch string) (int64, error) {
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		// An empty --template: no sample hooks, nothing but the repository.
		if _, err := c.run(ctx, "", nil, "", "init", "--quiet", "--bare", "--template=",
			"--initial-branch="+strings.TrimPrefix(headRef, "refs/heads/"), dir); err != nil {
			return 0, fmt.Errorf("fetch %s: %w", r, err)
		}
	}

	fctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := c.watch(fctx, dir, cancel)
	_, err := c.run(fctx, dir, env, authHeader, "fetch", "--quiet", "--depth=1", "--no-tags",
		"--no-recurse-submodules", "--no-write-fetch-head", cloneURL, "+refs/heads/"+branch+":"+headRef)
	stop()
	if err != nil {
		// Whatever ended it, a fetch that failed may have left lock files
		// that fail every later one: the next call starts from init.
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			return 0, fmt.Errorf("fetch %s: remove after failure: %w", r, rmErr)
		}
		if fctx.Err() == nil {
			return 0, fmt.Errorf("fetch %s: %w", r, err)
		}
		if errors.Is(context.Cause(fctx), ErrTooLarge) {
			return 0, fmt.Errorf("%s: %w", r, ErrTooLarge)
		}
		return 0, fmt.Errorf("fetch %s: %w", r, ctx.Err())
	}

	if err := c.prune(ctx, dir); err != nil {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			return 0, fmt.Errorf("fetch %s: remove after failure: %w", r, rmErr)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, fmt.Errorf("fetch %s: %w", r, ctxErr)
		}
		return 0, fmt.Errorf("fetch %s: %w", r, err)
	}

	size, err := dirSize(dir)
	if err != nil {
		return 0, fmt.Errorf("fetch %s: measure: %w", r, err)
	}
	if size > c.maxBytes {
		if err := os.RemoveAll(dir); err != nil {
			return 0, fmt.Errorf("fetch %s: remove: %w", r, err)
		}
		return 0, fmt.Errorf("%s: %w", r, ErrTooLarge)
	}
	return size, nil
}

// prune drops what headRef no longer reaches: the previous commit's objects
// and its entry in the shallow file. A bare clone keeps no reflog by default;
// it is expired anyway, as a reflog entry would keep the old commit alive.
// gc repacks what is left into one pack and removes the old packs and loose
// objects at once (--prune=now: no other process writes here).
func (c *Client) prune(ctx context.Context, dir string) error {
	if _, err := c.run(ctx, dir, nil, "", "reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all"); err != nil {
		return err
	}
	_, err := c.run(ctx, dir, nil, "", "gc", "--quiet", "--prune=now")
	return err
}

// watch measures dir every poll until stop is called, and cancels with
// ErrTooLarge once it is over the bound.
func (c *Client) watch(ctx context.Context, dir string, cancel context.CancelCauseFunc) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(c.poll)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := dirSize(dir); err == nil && n > c.maxBytes {
					cancel(ErrTooLarge)
					return
				}
			}
		}
	})
	return func() {
		close(done)
		wg.Wait()
	}
}

// dirSize is the bytes of the regular files under dir. git renames and
// deletes temporary files while it runs: a file gone mid-walk is skipped.
// A file under two names counts once: git finishes an object by linking its
// temporary file to the final name before it unlinks the temporary one, and
// a rename mid-walk shows one file twice.
func dirSize(dir string) (int64, error) {
	var total int64
	seen := map[uint64]bool{}
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			if seen[st.Ino] {
				return nil
			}
			seen[st.Ino] = true
		}
		total += info.Size()
		return nil
	})
	return total, err
}

// Head is the commit r's clone holds, or ErrNoClone when there is none.
func (c *Client) Head(ctx context.Context, r Repo) (string, error) {
	dir, err := c.dir(r)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		return "", fmt.Errorf("%s: %w", r, ErrNoClone)
	}
	// --verify --quiet exits 1, saying nothing, for a ref that is not there:
	// a repository whose first fetch never finished.
	out, err := c.run(ctx, dir, nil, "", "rev-parse", "--verify", "--quiet", headRef+"^{commit}")
	if err != nil {
		if exitCode(err) == 1 {
			return "", fmt.Errorf("%s: %w", r, ErrNoClone)
		}
		return "", fmt.Errorf("head %s: %w", r, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Remove deletes r's clone. A clone that is not there is not an error.
func (c *Client) Remove(r Repo) error {
	dir, err := c.dir(r)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove %s: %w", r, err)
	}
	return nil
}

// Clones are the team's clones on disk, every <project>/<slug>.git under
// its directory; none when it has none. Other entries are left out: Remove
// could not name them.
func (c *Client) Clones(team string) ([]Repo, error) {
	if err := checkSegment(team); err != nil {
		return nil, err
	}
	projects, err := os.ReadDir(filepath.Join(c.root, team))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list clones of %s: %w", team, err)
	}
	var out []Repo
	for _, p := range projects {
		if !p.IsDir() || checkSegment(p.Name()) != nil {
			continue
		}
		repos, err := os.ReadDir(filepath.Join(c.root, team, p.Name()))
		if err != nil {
			return nil, fmt.Errorf("list clones of %s: %w", team, err)
		}
		for _, r := range repos {
			slug, ok := strings.CutSuffix(r.Name(), ".git")
			if !r.IsDir() || !ok || checkSegment(slug) != nil {
				continue
			}
			out = append(out, Repo{Team: team, Project: p.Name(), Slug: slug})
		}
	}
	return out, nil
}

// baseConfig goes in front of every command. Nothing in it is secret, so it
// can stand in argv: no hooks, no credential helper (the header is the only
// credential), http(s) only, no redirect (the header would follow it to
// another host), no background maintenance writing under a directory about
// to be removed, never a submodule.
var baseConfig = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "credential.helper=",
	"-c", "protocol.allow=never",
	"-c", "protocol.http.allow=always",
	"-c", "protocol.https.allow=always",
	"-c", "http.followRedirects=false",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
	"-c", "fetch.recurseSubmodules=false",
	"-c", "submodule.recurse=false",
}

// command builds every git process. gitDir "" is a command outside any
// repository (ls-remote, init). git runs in its own process group, and a
// cancelled ctx kills the whole group: fetch works through children
// (remote-https, index-pack) that would outlive their parent and keep
// writing.
func (c *Client) command(ctx context.Context, gitDir string, env []string, args ...string) *exec.Cmd {
	argv := append([]string{}, baseConfig...)
	if gitDir != "" {
		// safe.directory: a volume chowned by hand may belong to another uid,
		// and git then refuses every command in it.
		argv = append(argv, "-c", "safe.directory="+gitDir, "--git-dir="+gitDir)
	}
	argv = append(argv, args...)
	cmd := exec.CommandContext(ctx, c.git, argv...) //nolint:gosec // argv without a shell; every caller-supplied part is validated before it gets here
	cmd.Dir = c.root
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1")
	cmd.Env = append(cmd.Env, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd) }
	cmd.WaitDelay = waitDelay
	return cmd
}

// killGroup kills git and every child it started.
func killGroup(cmd *exec.Cmd) error {
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return nil
}

// run runs one git command to its end and returns its stdout. authHeader is
// redacted from the error, which quotes git's stderr.
func (c *Client) run(ctx context.Context, gitDir string, env []string, authHeader string, args ...string) ([]byte, error) {
	cmd := c.command(ctx, gitDir, env, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Killed for a ctx: say that, not "signal: killed".
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("git %s: %w", args[0], ctxErr)
		}
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err,
			redact(strings.TrimSpace(stderr.String()), authHeader))
	}
	return stdout.Bytes(), nil
}

// headerEnv hands git the Authorization header through its environment
// config: an argument shows in the process list, an environment variable
// only to the same user, and nothing of it is written to the repository.
// Appended after the process's own GIT_CONFIG_* entries, never over them.
func headerEnv(authHeader string) []string {
	if authHeader == "" {
		return nil
	}
	n, _ := strconv.Atoi(os.Getenv("GIT_CONFIG_COUNT"))
	i := strconv.Itoa(n)
	return []string{
		"GIT_CONFIG_COUNT=" + strconv.Itoa(n+1),
		"GIT_CONFIG_KEY_" + i + "=http.extraHeader",
		"GIT_CONFIG_VALUE_" + i + "=Authorization: " + authHeader,
	}
}

// redact replaces the header's value, and its credential (what follows the
// scheme) on its own, wherever git's output quotes them.
func redact(s, authHeader string) string {
	_, credential, _ := strings.Cut(authHeader, " ")
	for _, secret := range []string{authHeader, credential} {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "REDACTED")
		}
	}
	return s
}

// exitCode is git's exit status behind a wrapped error, -1 when the error is
// not an exit.
func exitCode(err error) int {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	return -1
}
