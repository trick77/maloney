package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/trick77/maloney/internal/app"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/tokens"
)

// runEvals scores the shipped prompts on the shipped corpus with a team's
// model, effort, gateway and key, as the team's scans use them, and stores the
// result for the Evals page. Exit codes as cmd/evals. It opens no database, so
// no daily budget counts its calls: -max-calls and -max-usd bound them.
//
// Nothing it prints or stores names the team, the gateway or a path of the
// host: the result is made to be published, the output to be pasted.
func runEvals(ctx context.Context, args []string, stdout, stderr io.Writer, lookup func(string) (string, bool), now func() time.Time) int {
	fl := flag.NewFlagSet("maloney evals", flag.ContinueOnError)
	fl.SetOutput(stderr)
	slug := fl.String("team", "", "slug of the team in teams.yaml whose model is asked (required)")
	samples := fl.Int("samples", 5, "answers per case; rates are over them")
	only := fl.String("cases", "", "comma-separated case names; empty is all")
	parallel := fl.Int("parallel", 3, "cases in flight")
	timeout := fl.Duration("timeout", 2*time.Hour, "cap on the whole run")
	maxCalls := fl.Int("max-calls", 600, "stop, without a result, before a call more than this")
	maxUSD := fl.String("max-usd", "", "stop, without a result, once the answered calls reach this many dollars; needs a model with a price")
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "maloney evals: %v\n", err)
		return 2
	}
	limits := evals.Limits{Calls: *maxCalls}
	switch {
	case *slug == "" || fl.NArg() > 0:
		return fail(errors.New("-team is required, and nothing but flags"))
	case *samples < 1 || *parallel < 1 || *maxCalls < 1 || *timeout <= 0:
		return fail(errors.New("-samples, -parallel, -max-calls and -timeout must be positive"))
	case *maxUSD != "":
		var ok bool
		if limits.NanoUSD, ok = config.ParseNanoUSD(*maxUSD); !ok {
			return fail(fmt.Errorf("-max-usd: want a positive amount such as 3 or 2.50, got %q", *maxUSD))
		}
	}
	cases, err := evals.SelectCases(*only)
	if err != nil {
		return fail(err)
	}
	if scans := len(cases) * *samples; scans > *maxCalls {
		return fail(fmt.Errorf("the scans alone are %d calls, over -max-calls %d: raise it or lower -samples", scans, *maxCalls))
	}

	// The configuration logs its other teams' faults, llmwire every call: the
	// service's log has the one, the summary the other.
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(logger)
	cfg, err := config.Load(lookup)
	if err != nil {
		return fail(err)
	}
	team, err := teamOf(cfg, *slug)
	if err != nil {
		return fail(err)
	}
	client, err := app.ModelClient(team, lookup, slog.Default())
	if err != nil {
		return fail(err)
	}
	if limits.NanoUSD > 0 && client.NoPrice() {
		return fail(fmt.Errorf("-max-usd: model %s has no price, so its dollars cannot be limited; use -max-calls", team.Model))
	}
	counter, err := tokens.New()
	if err != nil {
		return fail(err)
	}
	dir := evals.NewDir(cfg.EvalsPath())
	if err := dir.Prepare(); err != nil {
		return fail(fmt.Errorf("no result could be stored in evals/ under the data directory: %w", err))
	}

	_, _ = fmt.Fprintf(stdout, "%d cases, %d answer(s) each, with %s at effort %s; at most %d calls\n", len(cases), *samples, team.Model,
		team.ReasoningEffort, *maxCalls)
	started := now()
	ctx, cancel := context.WithTimeoutCause(ctx, *timeout, fmt.Errorf("the time of -timeout %s is over", *timeout))
	defer cancel()
	res, err := evals.Record(ctx, evals.Options{Asker: client, Count: counter.Count, Budget: config.DefaultChunkTokens,
		Samples: *samples, Parallel: *parallel, Progress: stdout, Limits: &limits}, cases, team.Model, team.ReasoningEffort)
	if err != nil {
		return fail(fmt.Errorf("%w; no result stored", err))
	}
	res.Write(stdout)
	if !res.Answered() {
		_ = res.Exit(stderr)
		return fail(errors.New("no scan was answered; no result stored"))
	}
	name, err := dir.Write(res, started)
	if err != nil {
		return fail(fmt.Errorf("the result could not be stored: %w", err))
	}
	code := res.Exit(stderr)
	_, _ = fmt.Fprintf(stdout, "\nresult: evals/%s in the data directory, shown on the Evals page\n", name)
	return code
}

// teamOf is the enabled team slug names.
func teamOf(cfg *config.Config, slug string) (*config.Team, error) {
	for _, t := range cfg.Teams {
		if t.Slug == slug {
			return t, nil
		}
	}
	if reason, ok := cfg.Disabled[slug]; ok {
		return nil, fmt.Errorf("-team: the team is disabled: %s", reason)
	}
	return nil, errors.New("-team: no such team in teams.yaml")
}
