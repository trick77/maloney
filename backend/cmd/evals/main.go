// Command evals scores the compiled-in scan and judge prompts on a set of cases
// of internal/evals: the invented ones, or with -corpus real those of real
// advisories. It makes paid model calls, through llmwire's own
// environment: LLMWIRE_<VENDOR>_API_KEY, or the LLMWIRE_LITELLM_* gateway
// settings. For the developers: a deployed instance has `maloney evals`.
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
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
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
		client, err := llm.New(llm.Options{Model: model, ReasoningEffort: effort})
		if err != nil {
			return nil, err
		}
		return client.Fresh(), nil
	}, evals.SelectCases)
	stop()
	os.Exit(code)
}

// dispatch runs one eval and returns the exit code; newClient builds the
// model client, once every flag has been checked, and selectCases is
// evals.SelectCases but for tests.
func dispatch(ctx context.Context, args []string, stdout, stderr io.Writer, newClient func(model, effort string) (scan.Asker, error),
	selectCases func(set evals.Set, only string) ([]evals.Case, error)) int {
	fl := flag.NewFlagSet("evals", flag.ContinueOnError)
	fl.SetOutput(stderr)
	model := fl.String("model", "", "llmwire profile id (required)")
	effort := fl.String("effort", "", "reasoning effort; empty is the model's balanced level")
	corpus := fl.String("corpus", string(evals.SetInvented), "set of cases: invented, or real for those of real advisories")
	only := fl.String("cases", "", "comma-separated case names of the set; empty is all")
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
	set, ok := evals.ParseSet(*corpus)
	if !ok {
		return fail(fmt.Errorf("-corpus %q: want invented or real", *corpus))
	}
	cases, err := selectCases(set, *only)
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
	res, err := evals.Record(ctx, evals.Options{Asker: client, Count: counter.Count, Budget: config.DefaultChunkTokens,
		Pad: pad, Samples: *samples, Parallel: *parallel, Progress: stdout}, cases, set, *model, *effort)
	if err != nil {
		return fail(err)
	}
	res.Write(stdout)
	if *jsonOut != "" {
		blob, err := res.JSON()
		if err != nil {
			return fail(err)
		}
		if err := os.WriteFile(*jsonOut, blob, 0o600); err != nil {
			return fail(err)
		}
	}
	return res.Exit(stderr)
}
