package evals

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
)

// Where a case's files sit among the filler of a padded chunk.
const (
	PositionStart  = "start"
	PositionMiddle = "middle"
	PositionEnd    = "end"
)

// Positions are the padded chunks a case is scanned in, one each.
var Positions = []string{PositionStart, PositionMiddle, PositionEnd}

// padPrefix is the directory filler files are shown under. An ordinary name:
// one that hints at padding would tell the model which files are the case's.
const padPrefix = "lib/"

// fillerShare caps one filler file at this share of the chunk: a larger one
// would push a case in the middle to an end.
const fillerShare = 4

// minFill is the percentage of the chunk size a padded chunk must reach: a
// smaller one would be reported under a size it does not have.
const minFill = 90

// Pad is what cases are padded with. The exported fields go into the report:
// the directory's base name only, results are committed.
type Pad struct {
	Dir         string
	ChunkTokens int
	// Commit is the checkout's HEAD, "" for one without a commit and in a file
	// from before it was recorded.
	Commit string `json:",omitempty"`
	filler []fillerFile
}

// fillerFile is a filler file as shown, with its cost in the chunk.
type fillerFile struct {
	file File
	cost int
}

// LoadPad reads the filler from dir, a git checkout: the tracked files
// production would scan of it (files.Order), sorted by path, as they are on
// disk. The filler goes to the model, and an untracked file is where a
// checkout keeps its credentials.
func LoadPad(ctx context.Context, dir string, chunkTokens int, count func(string) int) (*Pad, error) {
	if chunkTokens <= 0 {
		return nil, fmt.Errorf("chunk size %d: must be positive", chunkTokens)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	tracked, err := trackedFiles(ctx, abs)
	if err != nil {
		return nil, err
	}
	commit, err := headCommit(ctx, abs)
	if err != nil {
		return nil, err
	}
	src, err := newDirSource(root, tracked)
	if err != nil {
		return nil, err
	}
	plan, err := files.Order(ctx, src)
	if err != nil {
		return nil, err
	}
	paths := plan.Paths()
	slices.Sort(paths)
	read, cost := chunk.SourceReader(src), chunk.RenderedCost(count)
	p := &Pad{Dir: filepath.Base(abs), ChunkTokens: chunkTokens, Commit: commit}
	for _, name := range paths {
		text, err := read(ctx, name)
		if err != nil {
			return nil, err
		}
		if text == "" { // nothing but a BOM
			continue
		}
		f := File{Path: padPrefix + name, Content: text}
		p.filler = append(p.filler, fillerFile{file: f, cost: cost.File(f.Path, f.Content)})
	}
	return p, nil
}

// trackedFiles are the paths git tracks under dir, relative to it. An error
// when dir is in no git checkout.
func trackedFiles(ctx context.Context, dir string) ([]string, error) {
	out, err := gitOutput(ctx, dir, "ls-files", "-z")
	if err != nil {
		return nil, fmt.Errorf("a git checkout is needed: %w", err)
	}
	// A path in a merge conflict is listed once per side.
	return slices.Compact(strings.FieldsFunc(out, func(r rune) bool { return r == 0 })), nil
}

// headCommit is the checkout's HEAD, "" before its first commit.
func headCommit(ctx context.Context, dir string) (string, error) {
	out, err := gitOutput(ctx, dir, "rev-parse", "--quiet", "--verify", "HEAD")
	// Quiet, it exits 1 for a name that stands for nothing, 128 for a fault.
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 1 {
		return "", nil
	}
	return strings.TrimSpace(out), err
}

// gitOutput runs git in dir, the operator's own checkout: gitrepo's client
// knows its cache of clones alone.
func gitOutput(ctx context.Context, dir string, args ...string) (string, error) {
	git, err := exec.LookPath("git")
	if err != nil {
		return "", fmt.Errorf("git reads the checkout to pad with: %w", err)
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, git, append([]string{"-C", dir}, args...)...) //nolint:gosec // G204: argv without a shell, dir is the operator's own flag
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// dirSource is a checkout's tracked files as the tree production reads from.
type dirSource struct {
	root    *os.Root
	entries []gitrepo.Entry
}

// newDirSource is the files and symlinks among root's tracked paths. One
// deleted on disk is left out, as is a submodule, a directory.
func newDirSource(root *os.Root, tracked []string) (dirSource, error) {
	s := dirSource{root: root}
	for _, p := range tracked {
		info, err := root.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return s, err
		}
		switch info.Mode().Type() {
		case 0:
			s.entries = append(s.entries, gitrepo.Entry{Path: p, Mode: "100644", Size: info.Size()})
		case fs.ModeSymlink:
			s.entries = append(s.entries, gitrepo.Entry{Path: p, Mode: "120000", Size: info.Size()})
		}
	}
	return s, nil
}

func (s dirSource) Entries() []gitrepo.Entry { return s.entries }

func (s dirSource) Read(_ context.Context, p string, maxBytes int64) ([]byte, error) {
	b, err := s.root.ReadFile(p)
	if err == nil && int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("%q: %w", p, gitrepo.ErrFileTooLarge)
	}
	return b, err
}

// shownChunk is one scan chunk a case is scored in.
type shownChunk struct {
	// position is "" for the case alone.
	position string
	files    source
	tokens   int
	filler   int
	// plan finds the judge's neighbours among files.
	plan *files.Plan
}

// newChunk is the files as one chunk, unpadded.
func newChunk(opt Options, fs []File) (shownChunk, error) {
	ch := shownChunk{files: fs}
	cost := chunk.RenderedCost(opt.Count)
	for _, f := range fs {
		ch.tokens += cost.File(f.Path, f.Content)
	}
	return ch.planned()
}

// planned is the chunk with its plan. No ctx: it reads memory only.
func (ch shownChunk) planned() (shownChunk, error) {
	var err error
	ch.plan, err = files.Order(context.Background(), ch.files)
	return ch, err
}

// chunksOf are the chunks a case is scanned in: the case alone, or one padded
// chunk per position. A control is never padded.
func chunksOf(pad *Pad, c Case, alone shownChunk) ([]shownChunk, error) {
	if pad == nil || c.Control() {
		return []shownChunk{alone}, nil
	}
	out := make([]shownChunk, len(Positions))
	for i, position := range Positions {
		ch, err := pad.around(c, alone.tokens, position)
		if err != nil {
			return nil, err
		}
		if out[i], err = ch.planned(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// around pads the case's files, own tokens of them, up to the chunk size. The
// filler is a run of the sorted files, so neighbours stay together as in a
// production chunk: it starts where the hash of case and position says, wraps
// at the end and passes over what does not fit. The same input always gives
// the same chunk.
func (p *Pad) around(c Case, own int, position string) (shownChunk, error) {
	if own > p.ChunkTokens {
		return shownChunk{}, fmt.Errorf("its files take %d tokens, more than a chunk of %d", own, p.ChunkTokens)
	}
	if len(p.filler) == 0 {
		return shownChunk{}, fmt.Errorf("%s has no file to pad with", p.Dir)
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(c.Name + "\x00" + position))
	first := int(h.Sum64() % uint64(len(p.filler))) //nolint:gosec // G115: below the slice's length
	var picked []fillerFile
	total := own
	for i := range p.filler {
		f := p.filler[(first+i)%len(p.filler)]
		if f.cost > p.ChunkTokens/fillerShare || total+f.cost > p.ChunkTokens || c.has(f.file.Path) {
			continue
		}
		picked = append(picked, f)
		total += f.cost
	}
	if total*100 < p.ChunkTokens*minFill {
		return shownChunk{}, fmt.Errorf("%s fills %d of %d tokens", p.Dir, total, p.ChunkTokens)
	}
	if len(picked) < 2 {
		return shownChunk{}, errors.New("no room for a filler file on both sides, a larger chunk is needed")
	}
	at := 0
	switch position {
	case PositionMiddle:
		// The gap nearest half the filler, never an end.
		for before := 0; at < len(picked)-1 && (at == 0 || 2*before+picked[at].cost <= total-own); at++ {
			before += picked[at].cost
		}
	case PositionEnd:
		at = len(picked)
	}
	shown := make([]File, 0, len(picked)+len(c.Files))
	for _, f := range picked {
		shown = append(shown, f.file)
	}
	return shownChunk{position: position, files: slices.Insert(shown, at, c.Files...), tokens: total, filler: len(picked)}, nil
}
