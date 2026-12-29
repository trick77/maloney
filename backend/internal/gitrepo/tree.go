package gitrepo

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// ErrNoEntry is a path the commit's tree does not have.
var ErrNoEntry = errors.New("no such path at that commit")

// ErrNotFile is an entry that is not a regular file: a symlink, whose blob is
// its target and would be read as if it were the file, or a submodule.
var ErrNotFile = errors.New("not a regular file")

// ErrFileTooLarge is a blob over the read cap. It was not read.
var ErrFileTooLarge = errors.New("file over the read cap")

// ErrReaderBroken is a Tree that answers no read any more: its stream broke
// or it was closed. Not a fault of the file asked for: every later read
// fails the same way.
var ErrReaderBroken = errors.New("git batch reader unusable")

var (
	// errBroken marks a reader whose stream is out of step with its requests.
	errBroken = fmt.Errorf("%w: broken", ErrReaderBroken)
	// errClosed marks a read after Close.
	errClosed = fmt.Errorf("%w: closed", ErrReaderBroken)
)

// Entry is one entry of a commit's tree.
type Entry struct {
	// Path is verbatim: newlines and non-UTF-8 bytes included.
	Path string
	// Mode is git's: 100644 or 100755 a file, 120000 a symlink, 160000 a
	// submodule.
	Mode string
	// Size is the blob's bytes, 0 for a submodule.
	Size int64
	oid  string
}

// Regular reports whether the entry is a file Read will return.
func (e Entry) Regular() bool { return e.Mode == "100644" || e.Mode == "100755" }

// OID is the entry's git object id: for a file, two commits hold the same
// content exactly when it is the same.
func (e Entry) OID() string { return e.oid }

// Tree is one commit of one clone: its listing, and its files read through
// one long-lived `git cat-file --batch`. Close it when the scan is done; the
// ctx given to Open bounds it too. Safe for concurrent use; reads are
// answered one at a time.
type Tree struct {
	entries []Entry
	byPath  map[string]int

	mu     sync.Mutex
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	closed bool
	// broken is set once the stream cannot be trusted to answer the request
	// it was asked: every later read fails rather than return another file's
	// bytes.
	broken error
}

// Open lists commit's tree in r's clone and starts the reader.
func (c *Client) Open(ctx context.Context, r Repo, commit string) (*Tree, error) {
	dir, err := c.dir(r)
	if err != nil {
		return nil, err
	}
	if !isSHA(commit) {
		return nil, fmt.Errorf("commit %q: not a full object id", commit)
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("%s: %w", r, ErrNoClone)
	}
	out, err := c.run(ctx, dir, nil, "", "ls-tree", "-r", "-l", "-z", "--full-tree", commit)
	if err != nil {
		return nil, fmt.Errorf("list %s at %s: %w", r, commit, err)
	}
	t := &Tree{byPath: map[string]int{}}
	if t.entries, err = parseTree(out); err != nil {
		return nil, fmt.Errorf("list %s at %s: %w", r, commit, err)
	}
	for i, e := range t.entries {
		t.byPath[e.Path] = i
	}

	t.cmd = c.command(ctx, dir, nil, "cat-file", "--batch")
	if t.in, err = t.cmd.StdinPipe(); err != nil {
		return nil, fmt.Errorf("open reader %s: %w", r, err)
	}
	stdout, err := t.cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open reader %s: %w", r, err)
	}
	if err := t.cmd.Start(); err != nil {
		return nil, fmt.Errorf("open reader %s: %w", r, err)
	}
	t.out = bufio.NewReaderSize(stdout, 64<<10)
	return t, nil
}

// parseTree reads `ls-tree -r -l -z`: "<mode> <type> <oid> <size>\t<path>"
// per NUL-terminated record, the size padded and "-" for a submodule.
func parseTree(out []byte) ([]Entry, error) {
	entries := []Entry{}
	for rec := range strings.SplitSeq(string(out), "\x00") {
		if rec == "" {
			continue
		}
		meta, path, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 4 {
			return nil, fmt.Errorf("unparseable tree record %q", rec)
		}
		var size int64
		if f[3] != "-" {
			n, err := strconv.ParseInt(f[3], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("unparseable size in %q", rec)
			}
			size = n
		}
		entries = append(entries, Entry{Path: path, Mode: f[0], Size: size, oid: f[2]})
	}
	return entries, nil
}

// Entries is every entry of the tree, files, symlinks and submodules alike.
// The slice is the Tree's own: do not modify it.
func (t *Tree) Entries() []Entry { return t.entries }

// Entry is the tree's entry at path, false when it has none.
func (t *Tree) Entry(path string) (Entry, bool) {
	i, ok := t.byPath[path]
	if !ok {
		return Entry{}, false
	}
	return t.entries[i], true
}

// Read returns the file at path, refusing one over maxBytes (ErrFileTooLarge)
// before git sends it. Only a regular file is read (ErrNotFile), and by its
// object id from the listing: no path is resolved, so no symlink followed.
func (t *Tree) Read(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	i, ok := t.byPath[path]
	if !ok {
		return nil, fmt.Errorf("read %q: %w", path, ErrNoEntry)
	}
	e := t.entries[i]
	if !e.Regular() {
		return nil, fmt.Errorf("read %q: mode %s: %w", path, e.Mode, ErrNotFile)
	}
	if e.Size > maxBytes {
		return nil, fmt.Errorf("read %q: %d bytes: %w", path, e.Size, ErrFileTooLarge)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, fmt.Errorf("read %q: %w", path, errClosed)
	}
	if t.broken != nil {
		return nil, fmt.Errorf("read %q: %w", path, t.broken)
	}
	// A ctx ending mid-read kills git; the read then fails on the stream.
	stop := context.AfterFunc(ctx, func() { _ = killGroup(t.cmd) })
	body, err := t.read(e)
	stop()
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		t.broken = fmt.Errorf("%w: %w", errBroken, err)
		return nil, fmt.Errorf("read %q: %w", path, t.broken)
	}
	return body, nil
}

// read asks for one blob by id and reads the answer: "<oid> blob <size>\n",
// the bytes, a newline. Any surprise is an error that breaks the reader.
func (t *Tree) read(e Entry) ([]byte, error) {
	if _, err := io.WriteString(t.in, e.oid+"\n"); err != nil {
		return nil, err
	}
	header, err := t.out.ReadString('\n')
	if err != nil {
		return nil, err
	}
	f := strings.Fields(header)
	if len(f) != 3 || f[0] != e.oid || f[1] != "blob" || f[2] != strconv.FormatInt(e.Size, 10) {
		return nil, fmt.Errorf("unexpected answer %q", strings.TrimSpace(header))
	}
	body := make([]byte, e.Size)
	if _, err := io.ReadFull(t.out, body); err != nil {
		return nil, err
	}
	if nl, err := t.out.ReadByte(); err != nil || nl != '\n' {
		return nil, errors.New("answer did not end where its size said")
	}
	return body, nil
}

// Close ends git and reaps it. Closing twice is not an error.
func (t *Tree) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	// EOF on stdin ends cat-file. A broken stream may have git blocked
	// writing an answer nobody reads: kill it instead of waiting.
	_ = t.in.Close()
	if t.broken != nil {
		_ = killGroup(t.cmd)
	}
	// A killed git reports it here; the reads already said what went wrong.
	_ = t.cmd.Wait()
	return nil
}

// isSHA is a full object id: 40 hex digits (SHA-1) or 64 (SHA-256).
func isSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
