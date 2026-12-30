package evals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

const padTokens = 4000

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

// checkout is a git checkout tracking n small Go files, more than one chunk of
// padTokens, beside files production does not scan.
func checkout(t *testing.T, n int) string {
	t.Helper()
	gittest.Bin(t)
	dir := filepath.Join(t.TempDir(), "service")
	for i := range n {
		write(t, dir, fmt.Sprintf("pkg/f%03d.go", i),
			fmt.Sprintf("package pkg\n\nfunc f%03d(in string) string {\n\treturn decorate%03d(in, %d)\n}\n", i, i, i))
	}
	for name, content := range map[string]string{
		"node_modules/x.js": "x()\n", "README.md": "prose\n", "pkg/f_test.go": "package pkg\n",
		"pkg/empty.go": "", "pkg/bom.go": "\ufeff", "pkg/nul.go": "package\x00pkg\n",
	} {
		write(t, dir, name, content)
	}
	gittest.Git(t, dir, "init", "-q")
	gittest.Git(t, dir, "add", ".")
	return dir
}

func loadPad(t *testing.T, dir string, chunkTokens int) *Pad {
	t.Helper()
	p, err := LoadPad(t.Context(), dir, chunkTokens, options(nil).Count)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// padded are the toy case's chunks, one per position.
func padded(t *testing.T, p *Pad) []shownChunk {
	t.Helper()
	alone, err := newChunk(options(nil), toy().Files)
	if err != nil {
		t.Fatal(err)
	}
	out, err := chunksOf(p, toy(), alone)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func shownNames(ch shownChunk) []string {
	out := make([]string, len(ch.files))
	for i, f := range ch.files {
		out[i] = f.Path
	}
	return out
}

func fillerNames(p *Pad) []string {
	var out []string
	for _, f := range p.filler {
		out = append(out, f.file.Path)
	}
	return out
}

func TestLoadPad_onlyScannedFiles(t *testing.T) {
	t.Parallel()
	p := loadPad(t, checkout(t, 3), padTokens)
	if got, want := fillerNames(p), []string{"lib/pkg/f000.go", "lib/pkg/f001.go", "lib/pkg/f002.go"}; !slices.Equal(got, want) {
		t.Errorf("filler %v, want %v", got, want)
	}
	if p.Dir != "service" {
		t.Errorf("dir %q, want the base name alone", p.Dir)
	}
}

func TestLoadPad_onlyTrackedFiles(t *testing.T) {
	t.Parallel()
	dir := checkout(t, 2)
	write(t, dir, "config/tracked.env", "PORT=8080\n")
	write(t, dir, ".gitignore", "ignored.go\n")
	outside := t.TempDir()
	write(t, outside, "outside.go", "package outside\n")
	if err := os.Symlink(filepath.Join(outside, "outside.go"), filepath.Join(dir, "pkg", "link.go")); err != nil {
		t.Fatal(err)
	}
	gittest.Git(t, dir, "add", ".")
	write(t, dir, ".env", "TOKEN=x\n")
	write(t, dir, "pkg/new.go", "package pkg\n")
	write(t, dir, "pkg/ignored.go", "package pkg\n")
	if err := os.Remove(filepath.Join(dir, "pkg", "f001.go")); err != nil {
		t.Fatal(err)
	}
	want := []string{"lib/config/tracked.env", "lib/pkg/f000.go"}
	if got := fillerNames(loadPad(t, dir, padTokens)); !slices.Equal(got, want) {
		t.Errorf("filler %v, want %v", got, want)
	}
	// The untracked .env is of a kind that is filler once tracked.
	gittest.Git(t, dir, "add", ".env")
	if got := fillerNames(loadPad(t, dir, padTokens)); !slices.Contains(got, "lib/.env") {
		t.Errorf("filler %v, want the tracked .env too", got)
	}
}

func TestLoadPad_commit(t *testing.T) {
	t.Parallel()
	dir := checkout(t, 1)
	if got := loadPad(t, dir, padTokens).Commit; got != "" {
		t.Errorf("commit %q before the first one", got)
	}
	gittest.Git(t, dir, "commit", "-q", "-m", "filler")
	if got, want := loadPad(t, dir, padTokens).Commit, gittest.Git(t, dir, "rev-parse", "HEAD"); got != want {
		t.Errorf("commit %q, want %q", got, want)
	}
}

func TestLoadPad_noCheckout(t *testing.T) {
	t.Parallel()
	gittest.Bin(t)
	dir := t.TempDir()
	write(t, dir, "a.go", "package a\n")
	if _, err := LoadPad(t.Context(), dir, padTokens, options(nil).Count); err == nil || !strings.Contains(err.Error(), "a git checkout is needed") {
		t.Errorf("error %v, want one that asks for a git checkout", err)
	}
}

func TestLoadPad_noGit(t *testing.T) {
	dir := checkout(t, 1)
	t.Setenv("PATH", t.TempDir())
	if _, err := LoadPad(t.Context(), dir, padTokens, options(nil).Count); !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("error %v, want %v", err, exec.ErrNotFound)
	}
}

func TestChunksOf_deterministic(t *testing.T) {
	t.Parallel()
	dir := checkout(t, 400)
	first, again := padded(t, loadPad(t, dir, padTokens)), padded(t, loadPad(t, dir, padTokens))
	for i := range first {
		if !reflect.DeepEqual(first[i].files, again[i].files) {
			t.Errorf("%s: two loads give two chunks", first[i].position)
		}
	}
	if slices.Equal(shownNames(first[0])[1:], shownNames(first[2])[:len(first[2].files)-1]) {
		t.Error("start and end have the same filler: the position is not in the seed")
	}
}

func TestChunksOf_sizeAndPositions(t *testing.T) {
	t.Parallel()
	count := options(nil).Count
	chunks := padded(t, loadPad(t, checkout(t, 400), padTokens))
	if len(chunks) != len(Positions) {
		t.Fatalf("%d chunks, want %d", len(chunks), len(Positions))
	}
	for i, ch := range chunks {
		cost, sum, before := chunk.RenderedCost(count), 0, 0
		for _, f := range ch.files {
			if f.Path == "a.go" {
				before = sum
			}
			sum += cost.File(f.Path, f.Content)
		}
		if sum != ch.tokens || sum > padTokens || sum*100 < padTokens*minFill {
			t.Errorf("%s: %d tokens, booked %d, want close below %d", ch.position, sum, ch.tokens, padTokens)
		}
		at, last := slices.Index(shownNames(ch), "a.go"), len(ch.files)-1
		switch want := Positions[i]; {
		case ch.position != want:
			t.Errorf("position %q, want %q", ch.position, want)
		case want == PositionStart && at != 0, want == PositionEnd && at != last,
			want == PositionMiddle && (before < padTokens*2/5 || before > padTokens*3/5):
			t.Errorf("%s: the case is file %d of 0-%d, %d tokens in", want, at, last, before)
		}
		if ch.filler != last {
			t.Errorf("%s: %d filler files booked of %d", ch.position, ch.filler, last)
		}
	}
}

func TestChunksOf_collidingPathLeftOut(t *testing.T) {
	t.Parallel()
	p := loadPad(t, checkout(t, 400), padTokens)
	c := toy()
	c.Files[0].Path = "lib/pkg/f000.go"
	// Exactly room for every filler file, so f000.go would be among them.
	p.ChunkTokens = 1 << 20
	own := p.ChunkTokens
	for _, f := range p.filler {
		own -= f.cost
	}
	ch, err := p.around(c, own, PositionEnd)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, name := range shownNames(ch) {
		if name == "lib/pkg/f000.go" {
			n++
		}
	}
	if n != 1 || len(ch.files) != 400 {
		t.Errorf("the path is shown %d times in %d files, want once in 400", n, len(ch.files))
	}
}

func TestChunksOf_refused(t *testing.T) {
	t.Parallel()
	c := toy()
	for name, tc := range map[string]struct{ files, tokens, own int }{
		"too little filler":       {3, padTokens, 200},
		"no filler":               {0, padTokens, 200},
		"case over the chunk":     {400, padTokens, padTokens + 1},
		"no room beside the case": {400, padTokens, padTokens - 1},
	} {
		if _, err := loadPad(t, checkout(t, tc.files), tc.tokens).around(c, tc.own, PositionMiddle); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadPad(t.Context(), filepath.Join(t.TempDir(), "nope"), padTokens, options(nil).Count); err == nil {
		t.Error("missing directory: accepted")
	}
}

// fillerAsker answers like fakeAsker, and reports a critical flaw in each of
// the first n filler files a scan shows, plus one with invented evidence.
type fillerAsker struct {
	fakeAsker
	n int
}

func (f fillerAsker) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	content, cost, outcome, err := f.fakeAsker.Ask(ctx, system, user, schema)
	if err != nil {
		return content, cost, outcome, err
	}
	var ans map[string][]map[string]any
	if err := json.Unmarshal([]byte(content), &ans); err != nil {
		return "", cost, llm.OutcomeError, err
	}
	if schema.Name == scan.SchemaName {
		n := 0
		for line := range strings.SplitSeq(user, "\n") {
			var i int
			path, ok := strings.CutPrefix(line, "## File: ")
			if !ok || n > f.n {
				continue
			}
			if _, err := fmt.Sscanf(path, padPrefix+"pkg/f%03d.go", &i); err != nil {
				continue
			}
			evidence := fmt.Sprintf("return decorate%03d(in, %d)", i, i)
			if n == f.n {
				evidence = "not in the file"
			}
			n++
			ans["findings"] = append(ans["findings"], map[string]any{"file": path, "line": 4, "end_line": 4,
				"category": "injection", "headline": "filler", "explanation": "e", "attack": "a",
				"evidence": []string{evidence}, "related": []string{}})
		}
	} else {
		for line := range strings.SplitSeq(user, "\n") {
			var cd struct {
				ID       int      `json:"id"`
				Headline string   `json:"headline"`
				Evidence []string `json:"evidence"`
			}
			if json.Unmarshal([]byte(line), &cd) == nil && cd.Headline == "filler" {
				ans["verdicts"] = append(ans["verdicts"], map[string]any{"id": cd.ID, "verdict": scan.VerdictCritical,
					"reason": "critical", "proof": cd.Evidence})
			}
		}
	}
	blob, err := json.Marshal(ans)
	return string(blob), cost, outcome, err
}

func TestRun_padded(t *testing.T) {
	t.Parallel()
	control := Case{Name: "control", Description: "d", Files: []File{{Path: "c.go", Content: "package c\n"}}}
	c := toy()
	c.Expected[0].Headline, c.Expected[1].Headline = "crit", "minor"
	cases := []Case{c, control}
	// Twelve files with findings, more than one judge run shows.
	opt := options(fillerAsker{fakeAsker{cases: cases}, 12})
	opt.Pad = loadPad(t, checkout(t, 400), padTokens)
	r, err := Run(t.Context(), opt, cases)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ErrIncomplete(); err != nil {
		t.Fatal(err)
	}
	if err := r.ErrWrong(); err != nil {
		t.Errorf("findings in filler files are held against the case: %v", err)
	}
	tt := r.Totals
	if tt.Chunks != 4 || tt.Seeded != 6 || tt.Caught != 6 || tt.CriticalCaught != 3 || tt.Extra != 0 || tt.CriticalFalse != 0 ||
		tt.Filler != 36 || tt.FillerCritical != 36 || len(tt.Dropped) != 0 || tt.Alone != 2 {
		t.Errorf("totals %+v", tt)
	}
	for _, ch := range r.Cases[0].Chunks {
		if d := ch.Samples[0].Dropped; len(d) != 1 || !d[0].Filler || d[0].Headline != "" || d[0].Evidence != nil {
			t.Errorf("%s: dropped %+v, want one in the filler, without its text", ch.Position, d)
		}
	}
	if ch := r.Cases[1].Chunks; len(ch) != 1 || ch[0].Position != "" || ch[0].FillerFiles != 0 {
		t.Errorf("control %+v, want one unpadded chunk", ch)
	}
	if alone := r.Cases[0].JudgeAlone; alone.Calls != 1 {
		t.Errorf("judge alone %+v, want one call per case", alone)
	}

	blob, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"Pad":{"Dir":"service","ChunkTokens":4000}`, `"Position":"middle"`} {
		if !strings.Contains(string(blob), want) {
			t.Errorf("report lacks %s", want)
		}
	}
}

// caseJudgeAsker answers like fillerAsker, but times out on a judge call that
// asks about none of the case's findings.
type caseJudgeAsker struct{ fillerAsker }

func (a caseJudgeAsker) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	if schema.Name == scan.JudgeSchemaName && !strings.Contains(user, `"headline":"crit"`) {
		return "", llm.CallCost{}, llm.OutcomeTimedOut, errors.New("no answer")
	}
	return a.fillerAsker.Ask(ctx, system, user, schema)
}

func TestRun_judgeFailedOnFillerAlone(t *testing.T) {
	t.Parallel()
	c := toy()
	c.Expected[0].Headline, c.Expected[1].Headline = "crit", "minor"
	asker := caseJudgeAsker{fillerAsker{fakeAsker{cases: []Case{c}}, 12}}
	// Seeded, but not what the asker's scan reports.
	unseen := c.Expected[1]
	unseen.ID, unseen.Headline, unseen.Lines = "unseen", "unseen", [2]int{20, 20}
	c.Expected = append(slices.Clone(c.Expected), unseen)
	opt := options(asker)
	opt.Pad = loadPad(t, checkout(t, 400), padTokens)
	r, err := Run(t.Context(), opt, []Case{c})
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range r.Cases[0].Chunks {
		s := ch.Samples[0]
		if !s.Judge.incomplete() || s.Unjudged != 0 || s.FillerUnjudged == 0 || s.FillerUnjudged == len(s.Filler) {
			t.Fatalf("%s: judge %+v, %d unjudged, %d of %d filler unjudged; want only a later run's filler",
				ch.Position, s.Judge, s.Unjudged, s.FillerUnjudged, len(s.Filler))
		}
		if got := ch.Rates[0].Critical; *got != (Share{1, 1}) {
			t.Errorf("%s: critical %s, want the sample counted", ch.Position, got)
		}
	}
	if tt := r.Totals; tt.CriticalCaught != 3 || tt.CriticalExpected != 3 || tt.FillerUnjudged == 0 || tt.Unjudged != 0 {
		t.Errorf("totals %+v", tt)
	}
	if err := r.ErrWrong(); err == nil || !strings.Contains(err.Error(), "missed unseen") {
		t.Errorf("wrong %v, want the missed entry", err)
	}
	if err := r.ErrIncomplete(); err == nil || !strings.Contains(err.Error(), "in filler files unjudged") {
		t.Errorf("incomplete %v, want the filler named", err)
	}
}

func TestScore_extraInCaseFileStaysExtra(t *testing.T) {
	t.Parallel()
	c := toy()
	filler := File{Path: "lib/b.go", Content: "query(input)\n"}
	inFiller := scan.Finding{File: filler.Path, Line: 1, EndLine: 1, Category: "injection", Headline: "h", Evidence: []string{"query(input)"}}
	ans := scan.Settle([]scan.Finding{at(20, "ssrf"), inFiller}, scan.IndexFiles(chunkFiles([]File{c.Files[0], filler})))
	critical := scan.JudgedCandidate{Verdict: scan.VerdictCritical, Reason: "critical", Judged: true}
	s := score(c, true, ans, []scan.JudgedCandidate{critical, critical})
	if s.Extra != 1 || s.CriticalFalse != 1 || len(s.Kept) != 1 || len(s.Filler) != 1 || s.Filler[0].File != filler.Path {
		t.Errorf("got %+v, want one extra in the case's file and one filler finding", s)
	}
}
