package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/tokens"
)

// parallelOrders is how many repositories are ordered at once.
const parallelOrders = 4

// order prints, per vulnerable real case, where a first scan of its whole
// repository comes to the flaw.
func order(ctx context.Context, args []string, stdout, stderr io.Writer, src source) int {
	fl := flag.NewFlagSet("evalcase order", flag.ContinueOnError)
	fl.SetOutput(stderr)
	clones := fl.String("clones", "", "directory for the repositories' clones, kept for the next run (required)")
	only := fl.String("cases", "", "comma-separated case names; empty is all")
	chunkTokens := fl.Int("chunk-tokens", config.DefaultChunkTokens, "size of a chunk")
	maxChunks := fl.Int("max-chunks", config.DefaultScanMaxChunks, "chunks a scan reads")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	fail := func(code int, err error) int {
		_, _ = fmt.Fprintf(stderr, "evalcase: %v\n", err)
		return code
	}
	if *clones == "" || fl.NArg() > 0 || *chunkTokens <= 0 || *maxChunks <= 0 {
		return fail(2, errors.New("-clones is required, sizes must be positive, and nothing but flags"))
	}
	cases, err := src.cases(*only)
	if err != nil {
		return fail(2, err)
	}
	counter, err := tokens.New()
	if err != nil {
		return fail(1, err)
	}
	git, err := exec.LookPath("git")
	if err != nil {
		return fail(1, err)
	}
	root, err := filepath.Abs(*clones)
	if err != nil {
		return fail(1, err)
	}
	client := gitrepo.New(git, root, math.MaxInt64)

	cases = slices.DeleteFunc(cases, evals.Case.Control)
	type answer struct {
		evals.Reach
		err error
	}
	answers := make([]answer, len(cases)) // printed in the cases' order
	cloning := map[string]*sync.Mutex{}   // by repository: git locks it against a second fetch
	for _, c := range cases {
		cloning[c.Source.Repo] = &sync.Mutex{}
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallelOrders)
	for i, c := range cases {
		wg.Go(func() {
			lock := cloning[c.Source.Repo]
			lock.Lock()
			repo, err := clone(ctx, git, root, src.git, *c.Source)
			lock.Unlock()
			if err != nil {
				answers[i].err = err
				return
			}
			slots <- struct{}{}
			defer func() { <-slots }()
			answers[i].Reach, answers[i].err = reach(ctx, client, repo, c, counter.Count, *chunkTokens, *maxChunks)
		})
	}
	wg.Wait()

	var read, together, spanning, failed int
	for i, c := range cases {
		r := answers[i]
		if r.err != nil {
			failed++
			_, _ = fmt.Fprintf(stdout, "%s: %v\n", c.Name, r.err)
			continue
		}
		where := "not read"
		if r.Chunk > 0 {
			read++
			where = fmt.Sprintf("chunk %d", r.Chunk)
		}
		_, _ = fmt.Fprintf(stdout, "%s: %s, file %d of %d", c.Name, where, r.Place, r.Listed)
		if r.Related > 0 {
			spanning++
			if r.Together() {
				together++
			}
			_, _ = fmt.Fprintf(stdout, ", %d of %d related beside it", r.Related-len(r.Apart), r.Related)
		}
		if len(r.Apart) > 0 {
			_, _ = fmt.Fprintf(stdout, ", apart: %s", strings.Join(r.Apart, " "))
		}
		_, _ = fmt.Fprintln(stdout)
	}
	_, _ = fmt.Fprintf(stdout, "read %d of %d, together with every related file %d of %d, %d without an answer\n",
		read, len(cases)-failed, together, spanning, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// reach measures the case in its repository's clone.
func reach(ctx context.Context, client *gitrepo.Client, repo gitrepo.Repo, c evals.Case,
	count func(string) int, chunkTokens, maxChunks int) (evals.Reach, error) {
	tree, err := client.Open(ctx, repo, c.Source.Commit)
	if err != nil {
		return evals.Reach{}, err
	}
	defer func() { _ = tree.Close() }()
	return evals.ReachOf(ctx, tree, c.Expected[0], count, chunkTokens, maxChunks)
}

// clone has from's commit, without its history, in a bare repository where a
// gitrepo.Client on root looks for the one it returns; fetched once. gitrepo's
// own Fetch knows the head of a branch only.
func clone(ctx context.Context, git, root, base string, from evals.Source) (gitrepo.Repo, error) {
	owner, name, _ := strings.Cut(from.Repo, "/")
	repo := gitrepo.Repo{Team: "evals", Project: owner, Slug: name}
	dir := filepath.Join(root, repo.Team, repo.Project, repo.Slug+".git")
	run := func(args ...string) error {
		var stderr bytes.Buffer
		// A fetch leaves its clean-up running behind, which fails the next one.
		// --git-dir, not -C: a GIT_DIR from a hook or an alias would win over
		// that, and the caller's own repository be written to.
		quiet := []string{"--git-dir=" + dir, "-c", "gc.auto=0", "-c", "maintenance.auto=false"}
		cmd := exec.CommandContext(ctx, git, append(quiet, args...)...) //nolint:gosec // G204: argv without a shell, repo and commit are a checked case's
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return repo, err
	}
	ref := "refs/evals/" + from.Commit
	// A run killed in a fetch leaves its locks, and every later one would fail on
	// them. Not the directory: another case may be reading in it.
	for _, lock := range []string{"config.lock", "shallow.lock", ref + ".lock"} {
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(lock))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return repo, err
		}
	}
	if err := run("init", "--quiet", "--bare"); err != nil {
		return repo, err
	}
	// The ref is written last, so it tells a commit that came whole.
	if run("rev-parse", "--quiet", "--verify", ref) == nil {
		return repo, nil
	}
	return repo, run("fetch", "--quiet", "--no-tags", "--depth=1", base+"/"+from.Repo, from.Commit+":"+ref)
}
