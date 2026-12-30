// Command evals scores the compiled-in scan and judge prompts on the seeded
// corpus of internal/evals. It makes paid model calls, through llmwire's own
// environment: LLMWIRE_<VENDOR>_API_KEY, or the LLMWIRE_LITELLM_* gateway
// settings.
//
//	go run ./cmd/evals -model mimo-v2.6-pro -effort high -json out.json
//
// -pad-dir fills the seeded cases up to a production-size chunk with the
// tracked files of a local git checkout, which are sent to the model.
//
// Exit 0: as the corpus says. 1: production would have got a case wrong. 2: a
// bad flag, or a call that never answered.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/run"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/tokens"
)

func main() {
	ctx, stop := run.Context(context.Background())
	code := dispatch(ctx, os.Args[1:], os.Stdout, os.Stderr, func(model, effort string) (scan.Asker, error) {
		return llm.New(llm.Options{Model: model, ReasoningEffort: effort})
	})
	stop()
	os.Exit(code)
}

// dispatch runs one eval and returns the exit code; newClient builds the
// model client, once every flag has been checked.
func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer, newClient func(model, effort string) (scan.Asker, error)) int {
	fl := flag.NewFlagSet("evals", flag.ContinueOnError)
	fl.SetOutput(stderr)
	model := fl.String("model", "", "llmwire profile id (required)")
	effort := fl.String("effort", "", "reasoning effort; empty is the model's balanced level")
	only := fl.String("cases", "", "comma-separated case names; empty is all")
	padDir := fl.String("pad-dir", "", "pad every seeded case with the tracked files of this git checkout (they go to the model)")
	chunkTokens := fl.Int("chunk-tokens", config.DefaultChunkTokens, "size of a padded chunk; needs -pad-dir")
	samples := fl.Int("samples", 1, "answers per chunk; rates are over them")
	parallel := fl.Int("parallel", 3, "chunks in flight")
	timeout := fl.Duration("timeout", 25*time.Minute, "cap on the whole run")
	jsonOut := fl.String("json", "", "write the report to this file")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "evals: %v\n", err)
		return 2
	}
	if *model == "" || fl.NArg() > 0 {
		return fail(errors.New("-model is required, and nothing but flags"))
	}
	sized := false
	fl.Visit(func(f *flag.Flag) { sized = sized || f.Name == "chunk-tokens" })
	switch {
	case sized && *padDir == "":
		return fail(errors.New("-chunk-tokens needs -pad-dir"))
	case *chunkTokens <= 0:
		return fail(errors.New("-chunk-tokens must be positive"))
	case *samples < 1:
		return fail(errors.New("-samples must be at least 1"))
	}
	cases, err := selectCases(*only)
	if err != nil {
		return fail(err)
	}
	corpusVersion, err := evals.CorpusVersion()
	if err != nil {
		return fail(err)
	}
	promptsVersion, err := evals.PromptsVersion()
	if err != nil {
		return fail(err)
	}
	counter, err := tokens.New()
	if err != nil {
		return fail(err)
	}
	var pad *evals.Pad
	if *padDir != "" {
		if pad, err = evals.LoadPad(ctx, *padDir, *chunkTokens, counter.Count); err != nil {
			return fail(fmt.Errorf("-pad-dir: %w", err))
		}
	}
	client, err := newClient(*model, *effort)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	res, err := evals.Run(ctx, evals.Options{Asker: client, Count: counter.Count, Budget: config.DefaultChunkTokens,
		Pad: pad, Samples: *samples, Parallel: *parallel, Progress: stdout}, cases)
	if err != nil {
		return fail(err)
	}
	res.Model, res.Effort, res.Corpus, res.Prompts = *model, *effort, corpusVersion, promptsVersion
	if res.Effort == "" {
		res.Effort = "balanced"
	}
	res.Write(stdout)
	if *jsonOut != "" {
		blob, err := json.MarshalIndent(res, "", " ")
		if err != nil {
			return fail(err)
		}
		if err := os.WriteFile(*jsonOut, append(blob, '\n'), 0o600); err != nil {
			return fail(err)
		}
	}
	wrong, incomplete := res.ErrWrong(), res.ErrIncomplete()
	if err := errors.Join(wrong, incomplete); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
	}
	switch {
	case wrong != nil:
		return 1
	case incomplete != nil:
		return 2
	}
	return 0
}

// selectCases is the corpus, or the named cases of it.
func selectCases(only string) ([]evals.Case, error) {
	cases, err := evals.LoadCorpus()
	if err != nil || only == "" {
		return cases, err
	}
	var out []evals.Case
	for name := range strings.SplitSeq(only, ",") {
		i := slices.IndexFunc(cases, func(c evals.Case) bool { return c.Name == strings.TrimSpace(name) })
		if i < 0 {
			return nil, fmt.Errorf("-cases: no case named %q", name)
		}
		out = append(out, cases[i])
	}
	return out, nil
}
