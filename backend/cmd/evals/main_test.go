package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/version"

	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

// asker gives every call the same answer.
type asker struct {
	content string
	outcome llm.Outcome
}

func (a asker) Ask(context.Context, string, string, llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	return a.content, llm.CallCost{}, a.outcome, nil
}

func TestDispatch_exitCodes(t *testing.T) {
	t.Parallel()
	silent := asker{content: `{"findings": [], "verdicts": [], "needs": []}`}
	for _, tc := range []struct {
		name string
		args []string
		a    asker
		want int
	}{
		{"clean control", []string{"-model", "m", "-cases", "control-clean-go"}, silent, 0},
		{"seeded flaw missed", []string{"-model", "m", "-cases", "go-search-sqli"}, silent, 1},
		{"no answer", []string{"-model", "m", "-cases", "control-clean-go"}, asker{outcome: llm.OutcomeTimedOut}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := dispatch(t.Context(), tc.args, io.Discard, io.Discard, func(string, string) (scan.Asker, error) { return tc.a, nil }, evals.SelectCases)
			if got != tc.want {
				t.Errorf("exit %d, want %d", got, tc.want)
			}
		})
	}
}

func TestDispatch_badFlagsBuildNoClient(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{}, {"-model", "m", "-cases", "nope"}, {"-model", "m", "-corpus", "both"}, {"-model", "m", "-corpus", ""},
		// A case of the other set.
		{"-model", "m", "-corpus", "real", "-cases", "go-search-sqli"}, {"-model", "m", "extra"}, {"-bogus"},
		{"-model", "m", "-samples", "0"}, {"-model", "m", "-chunk-tokens", "1000"}, {"-model", "m", "-pad-dir", t.TempDir(), "-chunk-tokens", "0"},
		{"-model", "m", "-pad-dir", filepath.Join(t.TempDir(), "nope")},
		// A directory, but no git checkout.
		{"-model", "m", "-pad-dir", t.TempDir()}} {
		got := dispatch(t.Context(), args, io.Discard, io.Discard, func(string, string) (scan.Asker, error) {
			t.Errorf("%v: client built", args)
			return nil, errors.New("no")
		}, evals.SelectCases)
		if got != 2 {
			t.Errorf("%v: exit %d, want 2", args, got)
		}
	}
}

func TestDispatch_paddedReport(t *testing.T) {
	t.Parallel()
	gittest.Bin(t)
	dir := filepath.Join(t.TempDir(), "service")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.go", i)), []byte("package service\n\nvar a = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gittest.Git(t, dir, "init", "-q")
	gittest.Git(t, dir, "add", ".")
	gittest.Git(t, dir, "commit", "-q", "-m", "filler")
	out := filepath.Join(t.TempDir(), "r.json")
	var stderr strings.Builder
	dispatch(t.Context(), []string{"-model", "m", "-cases", "go-search-sqli", "-pad-dir", dir, "-chunk-tokens", "3000", "-json", out},
		io.Discard, &stderr, func(string, string) (scan.Asker, error) {
			return asker{content: `{"findings": [], "verdicts": [], "needs": []}`}, nil
		}, evals.SelectCases)
	blob, err := os.ReadFile(out) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	var r evals.Report
	if err := json.Unmarshal(blob, &r); err != nil {
		t.Fatal(err)
	}
	if r.Pad == nil || r.Pad.Dir != "service" || r.Pad.ChunkTokens != 3000 || r.Pad.Commit != gittest.Git(t, dir, "rev-parse", "HEAD") || len(r.Cases[0].Chunks) != len(evals.Positions) {
		t.Errorf("report %+v", r)
	}
	if strings.Contains(string(blob), filepath.Dir(dir)) {
		t.Error("the report holds the pad directory's path")
	}
}

func TestDispatch_writesReport(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "r.json")
	dispatch(t.Context(), []string{"-model", "m", "-cases", "control-clean-go", "-json", out}, io.Discard, io.Discard,
		func(string, string) (scan.Asker, error) { return asker{content: `{"findings": []}`}, nil }, evals.SelectCases)
	blob, err := os.ReadFile(out) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	corpus, errC := evals.CorpusVersion()
	prompts, errP := evals.PromptsVersion()
	if errC != nil || errP != nil {
		t.Fatal(errC, errP)
	}
	var r evals.Report
	if err := json.Unmarshal(blob, &r); err != nil || r.Model != "m" || r.Effort != "balanced" || r.Version != version.String() || r.Version == "" || r.Corpus != corpus || r.Prompts != prompts || len(r.Cases) != 1 || strings.Contains(string(blob), `"Set"`) {
		t.Errorf("report %+v, %v; want corpus %s, prompts %s", r, err, corpus, prompts)
	}
}

// -corpus real asks for the real set, and the report names it and its
// fingerprint.
func TestDispatch_realSet(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "r.json")
	selectCases := func(set evals.Set, only string) ([]evals.Case, error) {
		if set != evals.SetReal || only != "a,b" {
			t.Errorf("cases %q of %q are selected", only, set)
		}
		return evals.ReadCases(os.DirFS("../../internal/evals/testdata/real"), "*.json", set)
	}
	code := dispatch(t.Context(), []string{"-model", "m", "-corpus", "real", "-cases", "a,b", "-json", out}, io.Discard, io.Discard,
		func(string, string) (scan.Asker, error) {
			return asker{content: `{"findings": [], "verdicts": [], "needs": []}`}, nil
		}, selectCases)
	if code != 1 {
		t.Errorf("exit %d, want 1 for the advisories missed", code)
	}
	blob, err := os.ReadFile(out) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	version, err := evals.SetVersion(evals.SetReal)
	if err != nil {
		t.Fatal(err)
	}
	var r evals.Report
	if err := json.Unmarshal(blob, &r); err != nil || r.CaseSet() != evals.SetReal || r.Corpus != version || r.Totals.Seeded != 2 || r.Totals.Fixed != 1 {
		t.Errorf("report %+v, %v; want the real set at %s", r, err, version)
	}
}
