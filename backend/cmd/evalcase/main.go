// Command evalcase fetches the files of a real eval case from GitHub, and
// proves that the cases of internal/evals/corpus/real hold them unchanged. It
// asks no model.
//
//	go run ./cmd/evalcase fetch -repo owner/name -commit <40 hex> -name <case> \
//		-advisory <GHSA id> -licence MIT -severity high [-fixed] -out <dir> path...
//	go run ./cmd/evalcase check
//	go run ./cmd/evalcase order -clones <dir> [-cases a,b]
//
// order fetches each vulnerable case's whole repository and prints in which
// chunk a first scan shows the flaw, and which of its related files with it.
//
// fetch writes a skeleton: description, expected and judge_candidates are the
// author's.
//
// Exit 0: written, or every file is equal. 1: a file differs, or could not be
// fetched. 2: bad usage.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/trick77/ship/kit/run"

	"github.com/trick77/maloney/internal/evals"
)

const (
	rawURL = "https://raw.githubusercontent.com"
	// parallel is how many files check fetches at once.
	parallel = 8
	// maxFile is above any file a case may have; a longer answer is an error.
	maxFile = 4 << 20
)

func main() {
	ctx, stop := run.Context(context.Background())
	code := dispatch(ctx, os.Args[1:], os.Stdout, os.Stderr, source{
		base: rawURL, git: "https://github.com",
		cases:  func(only string) ([]evals.Case, error) { return evals.SelectCases(evals.SetReal, only) },
		client: &http.Client{Timeout: 30 * time.Second}, pause: 2 * time.Second})
	stop()
	os.Exit(code)
}

// dispatch runs one subcommand against src and returns the exit code.
func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer, src source) int {
	if len(args) > 0 {
		switch args[0] {
		case "fetch":
			return fetch(ctx, args[1:], stdout, stderr, src)
		case "check":
			return check(ctx, args[1:], stdout, stderr, src)
		case "order":
			return order(ctx, args[1:], stdout, stderr, src)
		}
	}
	_, _ = fmt.Fprintln(stderr, "usage: evalcase fetch|check|order [flags]")
	return 2
}

// source is where files are fetched from.
type source struct {
	base   string
	git    string // where order clones from
	cases  func(only string) ([]evals.Case, error)
	client *http.Client  // with the timeout of one request
	pause  time.Duration // before the one retry
}

// file is the repository's file at commit.
func (s source) file(ctx context.Context, repo, commit, name string) ([]byte, error) {
	b, again, err := s.get(ctx, repo, commit, name)
	if !again {
		return b, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(s.pause):
	}
	b, _, err = s.get(ctx, repo, commit, name)
	return b, err
}

// get asks once; again says that the same question may get another answer.
func (s source) get(ctx context.Context, repo, commit, name string) (body []byte, again bool, err error) {
	segments := strings.Split(name, "/")
	for i, p := range segments {
		segments[i] = url.PathEscape(p)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		s.base+"/"+repo+"/"+commit+"/"+strings.Join(segments, "/"), nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		again := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return nil, again, errors.New(resp.Status)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxFile+1))
	if err == nil && len(body) > maxFile {
		err = fmt.Errorf("over %d bytes", maxFile)
	}
	return body, false, err
}

func fetch(ctx context.Context, args []string, stdout, stderr io.Writer, src source) int {
	fl := flag.NewFlagSet("evalcase fetch", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var from evals.Source
	fl.StringVar(&from.Repo, "repo", "", "owner/name on github.com")
	fl.StringVar(&from.Commit, "commit", "", "the 40 hex digits of the commit")
	fl.StringVar(&from.Advisory, "advisory", "", "GHSA id")
	fl.StringVar(&from.Licence, "licence", "", "MIT or Apache-2.0")
	fl.StringVar(&from.Severity, "severity", "", "the advisory's severity")
	fl.BoolVar(&from.Fixed, "fixed", false, "the commit is the one that fixed the advisory")
	name := fl.String("name", "", "name of the case")
	out := fl.String("out", "", "directory to write <name>.json to")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	fail := func(code int, err error) int {
		_, _ = fmt.Fprintf(stderr, "evalcase: %v\n", err)
		return code
	}
	if *out == "" || *name != filepath.Base(*name) {
		return fail(2, errors.New("-out is required, and a -name that is no path"))
	}
	c := evals.Case{Name: *name, Source: &from, Expected: []evals.Expectation{}}
	for _, p := range fl.Args() {
		if p != path.Clean(p) || path.IsAbs(p) || strings.HasPrefix(p, "../") {
			return fail(2, fmt.Errorf("%q is no path in a repository", p))
		}
		c.Files = append(c.Files, evals.File{Path: p})
	}
	if err := usable(c); err != nil {
		return fail(2, err)
	}
	for i, f := range c.Files {
		b, err := src.file(ctx, from.Repo, from.Commit, f.Path)
		if err == nil && !utf8.Valid(b) {
			err = errors.New("not UTF-8, which a case cannot hold")
		}
		if err != nil {
			return fail(1, fmt.Errorf("%s: %w", f.Path, err))
		}
		c.Files[i].Content = string(b)
	}
	var blob bytes.Buffer
	enc := json.NewEncoder(&blob)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return fail(1, err)
	}
	file := filepath.Join(*out, *name+".json")
	if err := write(file, blob.Bytes()); err != nil {
		return fail(1, err)
	}
	_, _ = fmt.Fprintf(stdout, "%s: %d files\n", file, len(c.Files))
	return 0
}

// usable checks c's own fields as the corpus will, before anything is fetched:
// with the author's part filled in by a dummy.
func usable(c evals.Case) error {
	c.Description = "x"
	c.Files = append([]evals.File(nil), c.Files...)
	for i := range c.Files {
		c.Files[i].Content = "x"
	}
	if len(c.Files) > 0 {
		dummy := []evals.Expectation{{ID: "x", File: c.Files[0].Path, Lines: [2]int{1, 1}, Category: "injection",
			Headline: "x", Attack: "x", Why: "x"}}
		if c.Twin() {
			c.JudgeCandidates = dummy
		} else {
			c.Expected = dummy
		}
	}
	return evals.CheckCase(c)
}

// write writes a new file: a case an author has worked on is never replaced.
func write(file string, blob []byte) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // the caller's own path, a file of the repository
	if err != nil {
		return err
	}
	_, err = f.Write(blob)
	return errors.Join(err, f.Close())
}

func check(ctx context.Context, args []string, stdout, stderr io.Writer, src source) int {
	fl := flag.NewFlagSet("evalcase check", flag.ContinueOnError)
	fl.SetOutput(stderr)
	dir := fl.String("dir", "internal/evals/corpus/real", "directory of the cases")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if fl.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "evalcase: check takes nothing but flags")
		return 2
	}
	cases, err := evals.ReadCases(os.DirFS(*dir), "*.json", evals.SetReal)
	if err == nil && len(cases) == 0 {
		err = fmt.Errorf("no case in %s", *dir)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "evalcase: %v\n", err)
		return 1
	}

	var wg sync.WaitGroup
	slots := make(chan struct{}, parallel)
	faults := make([][]string, len(cases)) // by case and file: printed in their order
	files := 0
	for i, c := range cases {
		faults[i] = make([]string, len(c.Files))
		files += len(c.Files)
		for j, f := range c.Files {
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				switch b, err := src.file(ctx, c.Source.Repo, c.Source.Commit, f.Path); {
				case err != nil:
					faults[i][j] = err.Error()
				case string(b) != f.Content:
					faults[i][j] = "differs from the repository's"
				}
			})
		}
	}
	wg.Wait()

	bad := 0
	for i, c := range cases {
		for j, f := range c.Files {
			if faults[i][j] != "" {
				bad++
				_, _ = fmt.Fprintf(stdout, "%s: %s: %s\n", c.Name, f.Path, faults[i][j])
			}
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d cases, %d files, %d not as in their repository\n", len(cases), files, bad)
	if bad > 0 {
		return 1
	}
	return 0
}
