package chunk

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
)

// bytesCount is the token count the tests use: one token per byte.
func bytesCount(s string) int { return len(s) }

// numbered is a file of n lines "0001\n".."nnnn\n", 5 bytes each.
func numbered(n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "%04d\n", i)
	}
	return b.String()
}

// fakeSource serves raw bytes from a map like a gitrepo.Tree: a missing path
// is ErrNoEntry, one over maxBytes ErrFileTooLarge; an error value wins.
type fakeSource struct {
	files map[string]string
	errs  map[string]error
}

func (s fakeSource) Entries() []gitrepo.Entry { return nil }

func (s fakeSource) Read(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.errs[path]; err != nil {
		return nil, err
	}
	c, ok := s.files[path]
	if !ok {
		return nil, fmt.Errorf("read %q: %w", path, gitrepo.ErrNoEntry)
	}
	if int64(len(c)) > maxBytes {
		return nil, fmt.Errorf("read %q: %w", path, gitrepo.ErrFileTooLarge)
	}
	return []byte(c), nil
}

// mapReader reads raw files through SourceReader, decoding included.
func mapReader(files map[string]string, errs map[string]error) Reader {
	return SourceReader(fakeSource{files, errs})
}

// decoded is a raw file's text as the chunks show it.
func decoded(t *testing.T, raw string) string {
	t.Helper()
	text, ok := files.Decode([]byte(raw))
	if !ok {
		t.Fatalf("%q does not decode", raw)
	}
	return text
}

type fileView struct {
	path  string
	start int
	first string // first line, without newline
	lines int
}

func view(c Chunk) []fileView {
	var out []fileView
	for _, f := range c.Files {
		ls := splitLines(f.Content)
		out = append(out, fileView{f.Path, f.StartLine, strings.TrimSuffix(ls[0], "\n"), len(ls)})
	}
	return out
}

func TestBuild(t *testing.T) {
	ten := "123456789\n"
	tests := []struct {
		name     string
		paths    []string
		files    map[string]string
		errs     map[string]error
		cur      Cursor
		budget   int
		maxFiles int
		want     []fileView
		next     Cursor
		done     bool
		scanned  int
		skipped  []Skipped
		tokens   int
	}{
		{
			name:   "greedy fill in the given order closes at the file that does not fit",
			paths:  []string{"c.go", "a.go", "b.go"},
			files:  map[string]string{"a.go": ten, "b.go": ten, "c.go": ten},
			budget: 25,
			want:   []fileView{{"c.go", 1, "123456789", 1}, {"a.go", 1, "123456789", 1}},
			next:   Cursor{2, 1}, scanned: 2, tokens: 20,
		},
		{
			name:   "cursor index over an unsorted list",
			paths:  []string{"z.go", "b.go", "a.go"},
			files:  map[string]string{"a.go": "a\n", "b.go": "b\n", "z.go": "z\n"},
			cur:    Cursor{1, 0},
			budget: 100,
			want:   []fileView{{"b.go", 1, "b", 1}, {"a.go", 1, "a", 1}},
			done:   true, scanned: 2, tokens: 4,
		},
		{
			name:   "exact fit",
			paths:  []string{"a.go", "b.go"},
			files:  map[string]string{"a.go": ten, "b.go": ten},
			budget: 20,
			want:   []fileView{{"a.go", 1, "123456789", 1}, {"b.go", 1, "123456789", 1}},
			done:   true, scanned: 2, tokens: 20,
		},
		{
			name:   "big file closes a non-empty chunk",
			paths:  []string{"a.go", "big.go"},
			files:  map[string]string{"a.go": ten, "big.go": numbered(200)},
			budget: 250,
			want:   []fileView{{"a.go", 1, "123456789", 1}},
			next:   Cursor{1, 1}, scanned: 1, tokens: 10,
		},
		{
			name:   "big file first window",
			paths:  []string{"big.go", "z.go"},
			files:  map[string]string{"big.go": numbered(200), "z.go": ten},
			budget: 250,
			want:   []fileView{{"big.go", 1, "0001", 50}},
			next:   Cursor{0, 11}, tokens: 250,
		},
		{
			name:   "big file middle window repeats 40 lines",
			paths:  []string{"big.go", "z.go"},
			files:  map[string]string{"big.go": numbered(200), "z.go": ten},
			cur:    Cursor{0, 11},
			budget: 250,
			want:   []fileView{{"big.go", 11, "0011", 50}},
			next:   Cursor{0, 21}, tokens: 250,
		},
		{
			name:   "big file last window holds only itself",
			paths:  []string{"big.go", "z.go"},
			files:  map[string]string{"big.go": numbered(200), "z.go": ten},
			cur:    Cursor{0, 171},
			budget: 250,
			want:   []fileView{{"big.go", 171, "0171", 30}},
			next:   Cursor{1, 1}, scanned: 1, tokens: 150,
		},
		{
			name:   "last window of the last file is done",
			paths:  []string{"big.go"},
			files:  map[string]string{"big.go": numbered(200)},
			cur:    Cursor{0, 171},
			budget: 250,
			want:   []fileView{{"big.go", 171, "0171", 30}},
			done:   true, scanned: 1, tokens: 150,
		},
		{
			name:   "tiny windows advance without overlap",
			paths:  []string{"big.go"},
			files:  map[string]string{"big.go": numbered(200)},
			cur:    Cursor{0, 21},
			budget: 100,
			want:   []fileView{{"big.go", 21, "0021", 20}},
			next:   Cursor{0, 41}, tokens: 100,
		},
		{
			name:   "line too long skips the whole file",
			paths:  []string{"long.go", "z.go"},
			files:  map[string]string{"long.go": "short\n" + strings.Repeat("x", 300) + "\n", "z.go": ten},
			budget: 250,
			want:   []fileView{{"z.go", 1, "123456789", 1}},
			done:   true, scanned: 1, tokens: 10,
			skipped: []Skipped{{"long.go", SkipLineTooLong}},
		},
		{
			name:  "every skip reason, ISO-8859-1 decoded",
			paths: []string{"a.go", "bin.go", "gone.go", "huge.go", "link.go", "latin.properties", "z.go"},
			files: map[string]string{
				"a.go": ten, "bin.go": "ab\x00cd\n", "latin.properties": "name=M\xfcller\n", "z.go": ten,
			},
			errs: map[string]error{
				"huge.go": fmt.Errorf("wrapped: %w", gitrepo.ErrFileTooLarge),
				"link.go": fmt.Errorf("wrapped: %w", gitrepo.ErrNotFile),
			},
			budget: 100,
			want: []fileView{
				{"a.go", 1, "123456789", 1}, {"latin.properties", 1, "name=Müller", 1}, {"z.go", 1, "123456789", 1},
			},
			done: true, scanned: 3, tokens: 33,
			skipped: []Skipped{
				{"bin.go", SkipBinary}, {"gone.go", SkipGone}, {"huge.go", SkipTooLarge}, {"link.go", SkipGone},
			},
		},
		{
			name:   "empty file counts as scanned",
			paths:  []string{"a.go", "b.go"},
			files:  map[string]string{"a.go": "", "b.go": ten},
			budget: 100,
			want:   []fileView{{"b.go", 1, "123456789", 1}},
			done:   true, scanned: 2, tokens: 10,
		},
		{
			name:     "maxFiles closes the chunk with budget left",
			paths:    []string{"0.go", "a.go", "b.go", "c.go"},
			files:    map[string]string{"a.go": ten, "b.go": ten, "c.go": ten},
			budget:   100,
			maxFiles: 2,
			want:     []fileView{{"a.go", 1, "123456789", 1}},
			next:     Cursor{2, 1}, scanned: 1, tokens: 10,
			skipped: []Skipped{{"0.go", SkipGone}},
		},
		{
			name:   "cursor line past the file's end finishes it",
			paths:  []string{"a.go", "c.go"},
			files:  map[string]string{"a.go": ten, "c.go": numbered(3)},
			cur:    Cursor{1, 7},
			budget: 100,
			done:   true, scanned: 1,
		},
		{
			name:   "cursor at the end",
			paths:  []string{"a.go"},
			files:  map[string]string{"a.go": ten},
			cur:    Cursor{1, 1},
			budget: 100,
			done:   true,
		},
		{
			name:   "cursor past the end",
			paths:  []string{"a.go"},
			files:  map[string]string{"a.go": ten},
			cur:    Cursor{5, 3},
			budget: 100,
			done:   true,
		},
		{
			name:   "empty repo",
			budget: 100,
			done:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ch, err := Build(t.Context(), tt.paths, tt.cur, tt.budget, RawCost(bytesCount), mapReader(tt.files, tt.errs), tt.maxFiles)
			if err != nil {
				t.Fatal(err)
			}
			if got := view(ch); !slices.Equal(got, tt.want) {
				t.Errorf("files = %+v, want %+v", got, tt.want)
			}
			if ch.Next != tt.next || ch.Done != tt.done {
				t.Errorf("next = %+v done = %v, want %+v %v", ch.Next, ch.Done, tt.next, tt.done)
			}
			if ch.Scanned != tt.scanned || ch.Tokens != tt.tokens {
				t.Errorf("scanned = %d tokens = %d, want %d %d", ch.Scanned, ch.Tokens, tt.scanned, tt.tokens)
			}
			if !slices.Equal(ch.Skipped, tt.skipped) {
				t.Errorf("skipped = %v, want %v", ch.Skipped, tt.skipped)
			}
		})
	}
}

// Shown agrees with what Build does with the file alone: shown to its last
// line, or skipped.
func TestShown(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"empty":                 {"", true},
		"whole":                 {"abcd\n", true},
		"window by window":      {numbered(9), true},
		"one line over":         {"ab\n" + strings.Repeat("x", 30) + "\n", false},
		"the last line over":    {numbered(5) + strings.Repeat("x", 30), false},
		"a line at the budget":  {numbered(5) + strings.Repeat("x", 19) + "\n", true},
		"a line one over it":    {numbered(5) + strings.Repeat("x", 20) + "\n", false},
		"no newline at the end": {"abcd", true},
	} {
		t.Run(name, func(t *testing.T) {
			const budget = 20
			cost := RawCost(bytesCount)
			if got := Shown("a.go", tc.content, budget, cost); got != tc.want {
				t.Errorf("Shown = %v, want %v", got, tc.want)
			}
			skipped := false
			for cur, done := (Cursor{}), false; !done; {
				ch, err := Build(t.Context(), []string{"a.go"}, cur, budget, cost, mapReader(map[string]string{"a.go": tc.content}, nil), 0)
				if err != nil {
					t.Fatal(err)
				}
				skipped = skipped || len(ch.Skipped) > 0
				cur, done = ch.Next, ch.Done
			}
			if skipped == tc.want {
				t.Errorf("Build skipped the file: %v, Shown wants %v", skipped, tc.want)
			}
		})
	}
}

func TestBuild_errors(t *testing.T) {
	files := map[string]string{"a.go": "x\n", "b.go": "y\n"}
	paths := []string{"a.go", "b.go"}

	if _, err := Build(t.Context(), paths, Cursor{Index: -1}, 100, RawCost(bytesCount), mapReader(files, nil), 0); err == nil {
		t.Error("negative cursor index accepted")
	}

	// A broken source fails the chunk, never a skip: every later file would
	// be skipped too.
	boom := fmt.Errorf("read: %w", gitrepo.ErrReaderBroken)
	_, err := Build(t.Context(), paths, Cursor{}, 100, RawCost(bytesCount),
		mapReader(files, map[string]error{"b.go": boom}), 0)
	if !errors.Is(err, gitrepo.ErrReaderBroken) {
		t.Errorf("err = %v, want ErrReaderBroken", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = Build(ctx, paths, Cursor{}, 100, RawCost(bytesCount), mapReader(files, nil), 0)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}

	// ctx ends during the first read: nothing read, the error.
	ctx, cancel = context.WithCancel(t.Context())
	_, err = Build(ctx, paths, Cursor{}, 100, RawCost(bytesCount), func(ctx context.Context, _ string) (string, error) {
		cancel()
		return "", ctx.Err()
	}, 0)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}

	// ctx ends during the second read: a.go is the chunk, b.go is next.
	ctx, cancel = context.WithCancel(t.Context())
	reads := 0
	ch, err := Build(ctx, paths, Cursor{}, 100, RawCost(bytesCount), func(ctx context.Context, p string) (string, error) {
		if reads++; reads == 2 {
			cancel()
			return "", ctx.Err()
		}
		return files[p], nil
	}, 0)
	if err != nil || !ch.Cut || ch.Done || ch.Next != (Cursor{1, 1}) || ch.Scanned != 1 || len(ch.Files) != 1 {
		t.Errorf("cut chunk = %+v, %v", ch, err)
	}

	_, err = Build(t.Context(), paths, Cursor{}, 100, RawCost(bytesCount),
		mapReader(files, map[string]error{"a.go": context.DeadlineExceeded}), 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestSourceReader(t *testing.T) {
	read := mapReader(map[string]string{
		"utf8.go":   "\xef\xbb\xbfpackage a\n",
		"latin.txt": "Z\xfcrich",
		"bin":       "a\x00b",
		"big.go":    strings.Repeat("x", files.MaxFileSize+1),
	}, nil)
	tests := []struct {
		path string
		want string
		err  error
	}{
		{"utf8.go", "package a\n", nil},
		{"latin.txt", "Zürich", nil},
		{"bin", "", ErrBinary},
		{"big.go", "", gitrepo.ErrFileTooLarge},
		{"missing.go", "", gitrepo.ErrNoEntry},
	}
	for _, tt := range tests {
		got, err := read(t.Context(), tt.path)
		if got != tt.want || !errors.Is(err, tt.err) || (tt.err == nil) != (err == nil) {
			t.Errorf("%s: %q, %v; want %q, %v", tt.path, got, err, tt.want, tt.err)
		}
	}
}

// An ISO-8859-1 file split into windows keeps its real line numbers, every
// line decoded.
func TestBuild_iso88591Windows(t *testing.T) {
	var raw strings.Builder
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&raw, "k%03d=M\xfcller\n", i)
	}
	fs := map[string]string{"a.properties": raw.String()}
	want := splitLines(decoded(t, raw.String()))
	seen := map[int]bool{}
	cur := Cursor{}
	for range 100 {
		ch, err := Build(t.Context(), []string{"a.properties"}, cur, 300, RawCost(bytesCount), mapReader(fs, nil), 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range ch.Files {
			for k, l := range splitLines(f.Content) {
				n := f.StartLine + k
				if l != want[n-1] || l != fmt.Sprintf("k%03d=Müller\n", n) {
					t.Fatalf("line %d = %q, want %q", n, l, want[n-1])
				}
				seen[n] = true
			}
		}
		if ch.Done {
			break
		}
		cur = ch.Next
	}
	if len(seen) != 200 {
		t.Errorf("%d lines shown, want 200", len(seen))
	}
}

// TestBuild_countIsLinear: splitting a 1 MiB file counts each line once
// per call, not every prefix.
func TestBuild_countIsLinear(t *testing.T) {
	content := numbered(9999) + strings.Repeat("abcdefghi\n", 100_000)
	lines := len(splitLines(content))
	calls := 0
	count := func(s string) int { calls++; return len(s) }
	read := func(context.Context, string) (string, error) { return content, nil }
	ch, err := Build(t.Context(), []string{"big.go"}, Cursor{0, 500}, 4096, RawCost(count), read, 0)
	if err != nil {
		t.Fatal(err)
	}
	if calls > lines {
		t.Errorf("count called %d times for %d lines", calls, lines)
	}
	if len(ch.Files) != 1 || ch.Files[0].StartLine != 500 {
		t.Errorf("files = %+v", view(ch))
	}
}

// RenderedCost's pieces are what Render writes: a window's heading and lines
// add up to its block, the blank line before it included.
func TestRenderedCost_matchesRender(t *testing.T) {
	content := "a\r\n" + strings.Repeat("b\n", 99_998) + "last"
	ls := splitLines(content)
	start := 99_990
	var b strings.Builder
	b.WriteString(renderedHead("x/y.go"))
	for k := start; k <= len(ls); k++ {
		b.WriteString(renderedLine(k, ls[k-1]))
	}
	window := strings.Join(ls[start-1:], "")
	if want := "\n" + Render([]File{{Path: "x/y.go", Content: window, StartLine: start}}); b.String() != want {
		t.Errorf("pieces:\n%q\nwant\n%q", b.String(), want)
	}
	first := renderedHead("x/y.go") + renderedLine(1, ls[0])
	if want := "\n" + Render([]File{{Path: "x/y.go", Content: ls[0], StartLine: 1}}); first != want {
		t.Errorf("first line = %q, want %q", first, want)
	}
}

func TestRender(t *testing.T) {
	got := Render([]File{
		{Path: "a.go", Content: "one\r\ntwo\n"},
		{Path: "b.go", Content: "x", StartLine: 0},
		{Path: "a.go", Content: "ninety\nninety-one", StartLine: 90},
	})
	want := "## File: a.go\n" +
		"    1  one\n" +
		"    2  two\n" +
		"…\n" +
		"   90  ninety\n" +
		"   91  ninety-one\n" +
		"\n" +
		"## File: b.go\n" +
		"    1  x\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// With RenderedCost a chunk's rendered block never passes the budget, even
// with one-character lines, where the gutter outweighs the code.
func TestBuild_renderedFitsBudget(t *testing.T) {
	files, errs, paths := repoFixture()
	files["src/short.go"] = strings.Repeat("x\n", 3000)
	paths = append(paths, "src/short.go")
	read := mapReader(files, errs)
	for _, budget := range []int{200, 1000, 5000} {
		cur := Cursor{}
		for range 10_000 {
			ch, err := Build(t.Context(), paths, cur, budget, RenderedCost(bytesCount), read, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(ch.Files) > 0 {
				rendered := len(Render(ch.Files))
				if rendered >= ch.Tokens || ch.Tokens > budget {
					t.Fatalf("budget %d at %+v: rendered %d bytes, counted %d", budget, cur, rendered, ch.Tokens)
				}
			}
			if ch.Done {
				break
			}
			cur = ch.Next
		}
	}
}

// fixtureSkipped is what repoFixture's walk skips at a budget under 500.
var fixtureSkipped = map[string]string{
	"src/bin.go": SkipBinary, "src/long.go": SkipLineTooLong, "src/huge2.go": SkipTooLarge,
	"src/gone.go": SkipGone, "README.json": SkipGone, "src/link.go": SkipGone,
}

// repoFixture is a repo with small files, empty files, an ISO-8859-1 file,
// every skip reason and big files that split into overlapping and tiny
// windows. The paths are in reverse path order: Build must not rely on any.
func repoFixture() (map[string]string, map[string]error, []string) {
	files := map[string]string{}
	for i := range 30 {
		files[fmt.Sprintf("src/f%02d.go", i)] = numbered(1 + (i*7)%23)
	}
	files["src/big.go"] = numbered(333)
	files["src/huge.go"] = numbered(1200)
	files["src/empty.go"] = ""
	files["src/bin.go"] = "a\x00b\n"
	files["src/latin.go"] = "a\xffb\n"
	files["src/long.go"] = "ok\n" + strings.Repeat("y", 500) + "\n"
	errs := map[string]error{
		"src/huge2.go": gitrepo.ErrFileTooLarge,
		"src/link.go":  gitrepo.ErrNotFile,
	}
	all := []string{"src/huge2.go", "src/link.go", "src/gone.go", "README.json"}
	for p := range files {
		all = append(all, p)
	}
	slices.Sort(all)
	slices.Reverse(all)
	return files, errs, all
}

func walk(t *testing.T, paths []string, budget, maxFiles int, read Reader) []Chunk {
	t.Helper()
	var out []Chunk
	cur := Cursor{}
	for range 10_000 {
		ch, err := Build(t.Context(), paths, cur, budget, RawCost(bytesCount), read, maxFiles)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ch)
		if ch.Done {
			return out
		}
		if ch.Next == cur {
			t.Fatalf("no progress at %+v", cur)
		}
		cur = ch.Next
	}
	t.Fatal("walk did not finish")
	return nil
}

func TestBuild_resume(t *testing.T) {
	files, errs, paths := repoFixture()
	for _, budget := range []int{60, 150, 250, 600} {
		for _, maxFiles := range []int{0, 3} {
			t.Run(fmt.Sprintf("budget=%d/maxFiles=%d", budget, maxFiles), func(t *testing.T) {
				read := mapReader(files, errs)
				straight := walk(t, paths, budget, maxFiles, read)

				// Restart before every chunk: each call fails once (a
				// crash after some reads), then a fresh call from the same
				// cursor goes through.
				var restarted []Chunk
				cur := Cursor{}
				for {
					calls := 0
					flaky := func(ctx context.Context, p string) (string, error) {
						calls++
						if calls == 2 {
							return "", errors.New("restart")
						}
						return read(ctx, p)
					}
					// Fails unless the chunk needs fewer than two reads.
					_, _ = Build(t.Context(), paths, cur, budget, RawCost(bytesCount), flaky, maxFiles)
					ch, err := Build(t.Context(), paths, cur, budget, RawCost(bytesCount), read, maxFiles)
					if err != nil {
						t.Fatal(err)
					}
					restarted = append(restarted, ch)
					if ch.Done {
						break
					}
					cur = ch.Next
				}
				if len(restarted) != len(straight) {
					t.Fatalf("restarted walk has %d chunks, straight %d", len(restarted), len(straight))
				}
				for i := range straight {
					if fmt.Sprintf("%+v", restarted[i]) != fmt.Sprintf("%+v", straight[i]) {
						t.Fatalf("chunk %d differs after restart:\n%+v\n%+v", i, restarted[i], straight[i])
					}
				}

				// Every line of every scanned file is in some chunk; the
				// skipped files are reported and never shown.
				seen := map[string]map[int]bool{}
				skipped := map[string]string{}
				scanned := 0
				var finished []string
				for _, ch := range straight {
					scanned += ch.Scanned
					if len(ch.Finished) != ch.Scanned {
						t.Fatalf("finished %v, scanned %d", ch.Finished, ch.Scanned)
					}
					finished = append(finished, ch.Finished...)
					for _, s := range ch.Skipped {
						skipped[s.Path] = s.Reason
					}
					for _, f := range ch.Files {
						if f.StartLine < 1 {
							t.Fatalf("%s: StartLine %d", f.Path, f.StartLine)
						}
						if seen[f.Path] == nil {
							seen[f.Path] = map[int]bool{}
						}
						want := splitLines(decoded(t, files[f.Path]))
						for k, l := range splitLines(f.Content) {
							n := f.StartLine + k
							if want[n-1] != l {
								t.Fatalf("%s:%d = %q, want %q", f.Path, n, l, want[n-1])
							}
							seen[f.Path][n] = true
						}
					}
				}
				if budget < 500 {
					if fmt.Sprint(skipped) != fmt.Sprint(fixtureSkipped) {
						t.Errorf("skipped = %v, want %v", skipped, fixtureSkipped)
					}
				}
				for p, c := range files {
					if _, ok := skipped[p]; ok || c == "" {
						continue
					}
					for n := 1; n <= len(splitLines(c)); n++ {
						if !seen[p][n] {
							t.Fatalf("%s:%d never shown", p, n)
						}
					}
				}
				if want := len(paths) - len(skipped); scanned != want {
					t.Errorf("scanned = %d, want %d", scanned, want)
				}
				// Each finished once, in order, and none that was skipped.
				want := slices.DeleteFunc(slices.Clone(paths), func(p string) bool { _, ok := skipped[p]; return ok })
				if !slices.Equal(finished, want) {
					t.Errorf("finished = %v, want %v", finished, want)
				}
			})
		}
	}
}

// A read budget running out mid-chunk cuts the chunk short at the first
// file not read. The cut moves later chunk boundaries, but the walk still
// shows every line of every scanned file and skips none of them.
func TestBuild_cutAtDeadline(t *testing.T) {
	files, errs, paths := repoFixture()
	for _, budget := range []int{60, 150, 600} {
		for _, every := range []int{2, 3, 5} {
			t.Run(fmt.Sprintf("budget=%d/cutAtRead=%d", budget, every), func(t *testing.T) {
				read := mapReader(files, errs)
				seen := map[string]map[int]bool{}
				skipped := map[string]bool{}
				scanned, cuts := 0, 0
				cur := Cursor{}
				for n := 0; ; n++ {
					if n > 10_000 {
						t.Fatal("walk did not finish")
					}
					ctx, cancel := context.WithCancel(t.Context())
					reads := 0
					ch, err := Build(ctx, paths, cur, budget, RawCost(bytesCount), func(ctx context.Context, p string) (string, error) {
						if reads++; reads == every {
							cancel() // the deadline, hit during this read
							return "", ctx.Err()
						}
						return read(ctx, p)
					}, 0)
					cancel()
					if err != nil {
						t.Fatal(err)
					}
					if ch.Cut {
						cuts++
					}
					scanned += ch.Scanned
					for _, s := range ch.Skipped {
						skipped[s.Path] = true
					}
					for _, f := range ch.Files {
						if seen[f.Path] == nil {
							seen[f.Path] = map[int]bool{}
						}
						for k := range splitLines(f.Content) {
							seen[f.Path][f.StartLine+k] = true
						}
					}
					if ch.Done {
						break
					}
					if ch.Next == cur {
						t.Fatalf("no progress at %+v", cur)
					}
					cur = ch.Next
				}
				if cuts == 0 {
					t.Fatal("no chunk was cut")
				}
				for p, c := range files {
					if skipped[p] || c == "" {
						continue
					}
					for n := 1; n <= len(splitLines(c)); n++ {
						if !seen[p][n] {
							t.Fatalf("%s:%d never shown", p, n)
						}
					}
				}
				if want := len(paths) - len(skipped); scanned != want {
					t.Errorf("scanned = %d, want %d", scanned, want)
				}
				if budget < 500 && len(skipped) != len(fixtureSkipped) {
					t.Errorf("skipped = %v, want the fixture's %d", skipped, len(fixtureSkipped))
				}
			})
		}
	}
}
