package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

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
			got := dispatch(t.Context(), tc.args, io.Discard, io.Discard, func(string, string) (scan.Asker, error) { return tc.a, nil })
			if got != tc.want {
				t.Errorf("exit %d, want %d", got, tc.want)
			}
		})
	}
}

func TestDispatch_badFlagsBuildNoClient(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{}, {"-model", "m", "-cases", "nope"}, {"-model", "m", "extra"}, {"-bogus"}} {
		got := dispatch(t.Context(), args, io.Discard, io.Discard, func(string, string) (scan.Asker, error) {
			t.Errorf("%v: client built", args)
			return nil, errors.New("no")
		})
		if got != 2 {
			t.Errorf("%v: exit %d, want 2", args, got)
		}
	}
}

func TestDispatch_writesReport(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "r.json")
	dispatch(t.Context(), []string{"-model", "m", "-cases", "control-clean-go", "-json", out}, io.Discard, io.Discard,
		func(string, string) (scan.Asker, error) { return asker{content: `{"findings": []}`}, nil })
	blob, err := os.ReadFile(out) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	var r evals.Report
	if err := json.Unmarshal(blob, &r); err != nil || r.Model != "m" || r.Effort != "balanced" || len(r.Cases) != 1 {
		t.Errorf("report %+v, %v", r, err)
	}
}
