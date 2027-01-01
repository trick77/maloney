package evals

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/llm"
)

func realCorpus(t *testing.T) []Case {
	t.Helper()
	cases, err := LoadSet(SetReal)
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

func size(c Case) int {
	n := 0
	for _, f := range c.Files {
		n += len(f.Content)
	}
	return n
}

// The bounds are the selection rule's, in corpus/real/README.md.
func TestRealCorpus_keepsTheRule(t *testing.T) {
	t.Parallel()
	byName := map[string]Case{}
	repos := map[string]int{}
	advisories, outside := 0, 0
	for _, c := range realCorpus(t) {
		byName[c.Name] = c
		// This is what fits every case into production's budget, too.
		if n := size(c); len(c.Files) > 4 || n > 160<<10 {
			t.Errorf("%s: %d files of %d bytes, want 4 of 160 KB at most", c.Name, len(c.Files), n)
		}
		for _, f := range c.Files {
			if len(f.Content) > 96<<10 {
				t.Errorf("%s: %s has %d bytes, want 96 KB at most", c.Name, f.Path, len(f.Content))
			}
		}
		if c.Twin() {
			continue
		}
		advisories++
		repos[c.Source.Repo]++
		_, repo, _ := strings.Cut(c.Source.Repo, "/")
		if want := strings.ToLower(repo + "-" + c.Source.Advisory); c.Name != want {
			t.Errorf("%s: want the name %s", c.Name, want)
		}
		if len(c.Expected) != 1 {
			t.Errorf("%s: %d expected entries, want one for the advisory", c.Name, len(c.Expected))
		}
		for _, e := range c.Expected {
			if e.Outside {
				outside++
			}
		}
	}
	if advisories < 33 || advisories > 40 {
		t.Errorf("%d advisories, want 33 to 40", advisories)
	}
	if len(repos) < 8 {
		t.Errorf("%d repositories, want 8 or more", len(repos))
	}
	if n := repos["openclaw/openclaw"]; n > 12 {
		t.Errorf("%d advisories of openclaw/openclaw, want 12 at most", n)
	}
	if outside > 6 {
		t.Errorf("%d advisories outside the category list, want 6 at most", outside)
	}

	for name, c := range byName {
		if !c.Twin() {
			continue
		}
		vulnerable, ok := byName[strings.TrimSuffix(name, "-fixed")]
		if !ok || vulnerable.Twin() {
			t.Errorf("%s: no case of the vulnerable commit", name)
			continue
		}
		if c.Source.Advisory != vulnerable.Source.Advisory || c.Source.Repo != vulnerable.Source.Repo ||
			c.Source.Commit == vulnerable.Source.Commit {
			t.Errorf("%s: source %+v beside %+v", name, *c.Source, *vulnerable.Source)
		}
		if len(c.JudgeCandidates) != 1 || len(vulnerable.Expected) != 1 {
			t.Errorf("%s: %d claims, want the one of its advisory", name, len(c.JudgeCandidates))
			continue
		}
		claim, want := c.JudgeCandidates[0], vulnerable.Expected[0]
		if claim.ID != want.ID || claim.Headline != want.Headline || claim.Attack != want.Attack || claim.Category != want.Category {
			t.Errorf("%s: the claim is not its advisory's", name)
		}
	}
}

// unpatched are the files a fix changes at a place of its advisory and that
// hold no place of the twin, with the reason.
var unpatched = map[string]string{
	"langchain-ghsa-6qv9-48xg-fc7f-fixed libs/core/langchain_core/prompts/prompt.py": "comments and types alone changed",
	"milvus-ghsa-mhjq-8c7m-3f7p-fixed pkg/util/constant.go":                          "the constants are gone, nothing stands in their place",
	"openclaw-ghsa-3m3q-x3gj-f79x-fixed extensions/voice-call/src/runtime.ts":        "the bypass is still there behind its switch",
}

// What a run of a twin counts as still reported hangs on its places alone: each
// is in the twin's files, the first one on code the fix wrote, and no file the
// fix changed at a place of the advisory is without one.
func TestRealCorpus_twinsCoverTheFix(t *testing.T) {
	t.Parallel()
	byName := map[string]Case{}
	for _, c := range realCorpus(t) {
		byName[c.Name] = c
	}
	file := func(c Case, path string) (File, bool) {
		i := slices.IndexFunc(c.Files, func(f File) bool { return f.Path == path })
		if i < 0 {
			return File{}, false
		}
		return c.Files[i], true
	}
	used := map[string]bool{}
	for name, c := range byName {
		if !c.Twin() {
			continue
		}
		vulnerable := byName[strings.TrimSuffix(name, "-fixed")]
		claim, places := c.JudgeCandidates[0], map[string]bool{}
		for _, a := range claim.Anchors() {
			places[a.File] = true
			if f, ok := file(c, a.File); !ok || a.Lines[0] < 1 || a.Lines[1] > len(f.Lines()) {
				t.Errorf("%s: %s:%d-%d is not in its files", name, a.File, a.Lines[0], a.Lines[1])
			}
		}
		now, _ := file(c, claim.File)
		before, _ := file(vulnerable, claim.File)
		old := before.Lines()
		if !slices.ContainsFunc(now.Lines()[claim.Lines[0]-1:claim.Lines[1]], func(l string) bool { return !slices.Contains(old, l) }) {
			t.Errorf("%s: %s:%d-%d is as it was before the fix", name, claim.File, claim.Lines[0], claim.Lines[1])
		}
		for _, a := range vulnerable.Expected[0].Anchors() {
			before, _ := file(vulnerable, a.File)
			now, ok := file(c, a.File)
			if !ok || now.Content == before.Content || places[a.File] {
				continue
			}
			key := name + " " + a.File
			if unpatched[key] == "" {
				t.Errorf("%s: the fix changes %s, which has a place of the advisory and none of the twin", name, a.File)
			}
			used[key] = true
		}
	}
	for key := range unpatched {
		if !used[key] {
			t.Errorf("%s is no exception", key)
		}
	}
}

func TestRealCorpus_shipsEveryLicence(t *testing.T) {
	t.Parallel()
	for _, c := range realCorpus(t) {
		file := filepath.Join("corpus", "real", "licences", strings.ReplaceAll(c.Source.Repo, "/", "-")+".txt")
		b, err := os.ReadFile(file)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if want := map[string]string{"MIT": "MIT License", "Apache-2.0": "Apache License"}[c.Source.Licence]; !strings.Contains(string(b), want) {
			t.Errorf("%s: %s is not the %s", c.Name, file, want)
		}
	}
}

// silent is a model that finds nothing and judges nothing.
type silent struct{}

func (silent) Ask(context.Context, string, string, llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	return `{"findings": [], "verdicts": [], "needs": []}`, llm.CallCost{}, llm.OutcomeOK, nil
}

// The smallest advisory in the category list, the smallest outside it and the
// smallest twin: building the chunks of the whole set takes a minute of CPU
// under the race detector.
func TestRealCorpus_runs(t *testing.T) {
	t.Parallel()
	smallest := map[string]Case{}
	for _, c := range realCorpus(t) {
		kind := "listed"
		switch {
		case c.Twin():
			kind = "twin"
		case c.Expected[0].Outside:
			kind = "outside"
		}
		if s, ok := smallest[kind]; !ok || size(c) < size(s) {
			smallest[kind] = c
		}
	}
	cases := slices.Collect(maps.Values(smallest))
	opt := options(silent{})
	opt.Budget = config.DefaultChunkTokens
	r, err := Record(t.Context(), opt, cases, SetReal, "m", "high")
	if err != nil {
		t.Fatal(err)
	}
	if r.CaseSet() != SetReal || len(r.Cases) != 3 {
		t.Errorf("a run of %q with %d cases, want 3 of %q", r.CaseSet(), len(r.Cases), SetReal)
	}
	if r.Totals.Seeded != 1 || r.Totals.Outside != 1 || r.Totals.Caught != 0 || r.Totals.OutsideLocated != 0 {
		t.Errorf("totals %+v, want nothing caught of one advisory and one outside the list", r.Totals)
	}
}
