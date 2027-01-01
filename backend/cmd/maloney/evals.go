package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/trick77/maloney/internal/app"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/tokens"
)

// runEvals scores the shipped prompts on the shipped corpus with a team's
// model, effort and gateway, as the team's scans use them, and stores the
// result for the Evals page. The key is the caller's, never the team's: whoever
// starts a run pays for it. Exit codes as cmd/evals. It opens no database, so
// no daily budget counts its calls: -max-calls and -max-usd bound them.
//
// Nothing it prints or stores names the team, the gateway or a path of the
// host: the result is made to be published, the output to be pasted. So a
// refusal repeats neither a configuration error nor what was typed, the slug
// included.
func runEvals(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, lookup func(string) (string, bool), now func() time.Time) int {
	return runEvalsOn(ctx, args, stdin, stdout, stderr, lookup, now, evals.SelectCases)
}

// runEvalsOn is runEvals with the cases from selectCases.
func runEvalsOn(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, lookup func(string) (string, bool), now func() time.Time,
	selectCases func(set evals.Set, only string) ([]evals.Case, error)) int {
	fl := flag.NewFlagSet("maloney evals", flag.ContinueOnError)
	fl.SetOutput(io.Discard) // its errors quote the arguments
	slug := fl.String("team", "", "slug of the team in teams.yaml whose model is asked, at its effort and gateway (required); its key is not used")
	keyStdin := fl.Bool("key-stdin", false, "read the gateway key to ask with from stdin, its first line; else "+config.EnvEvalsLLMKey+" holds it")
	samples := fl.Int("samples", 0, "answers per case; rates are over them (default 5, with -corpus real 3)")
	corpus := fl.String("corpus", string(evals.SetInvented), "set of cases: invented, or real for those of real advisories")
	only := fl.String("cases", "", "comma-separated case names of the set; empty is all")
	parallel := fl.Int("parallel", 3, "cases in flight")
	timeout := fl.Duration("timeout", 2*time.Hour, "cap on the whole run")
	maxCalls := fl.Int("max-calls", 600, "stop, without a result, before a call more than this")
	maxUSD := fl.String("max-usd", "", "stop, without a result, once the answered calls reach this many dollars; needs a model with a price")
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "maloney evals: %v\n", err)
		return 2
	}
	if err := fl.Parse(args); err != nil {
		fl.SetOutput(stderr)
		fl.Usage()
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return fail(errors.New("an unknown flag, or a flag without a value it takes"))
	}
	set, knownSet := evals.ParseSet(*corpus)
	given := false
	fl.Visit(func(f *flag.Flag) { given = given || f.Name == "samples" })
	if !given {
		*samples = 5
		if set == evals.SetReal {
			*samples = 3 // five need more than -max-calls, four so nearly that the run may die there, paid for
		}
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
			return fail(errors.New("-max-usd: want a positive amount such as 3 or 2.50"))
		}
	}
	if !knownSet {
		return fail(errors.New("-corpus: want invented or real"))
	}
	cases, err := selectCases(set, *only)
	if err != nil {
		return fail(err)
	}
	if calls := evals.EstimateCalls(cases, *samples); calls > *maxCalls {
		return fail(fmt.Errorf("the run needs about %d calls, more when some are made again, over the limit of %d: raise -max-calls or lower -samples", calls, *maxCalls))
	}
	key, err := evalsKey(*keyStdin, stdin, lookup)
	if err != nil {
		return fail(err)
	}

	// The configuration logs its other teams' faults, llmwire every call: the
	// service's log has the one, the summary the other.
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(logger)
	cfg, err := config.LoadWithoutModelKeys(lookup)
	if err != nil {
		if _, envErr := config.LoadEnv(lookup); envErr != nil {
			return fail(errEnv)
		}
		return fail(errTeamsFile)
	}
	team, err := teamOf(cfg, *slug)
	if err != nil {
		return fail(err)
	}
	client, err := app.ModelClient(team, key, lookup, slog.Default())
	if err != nil {
		return fail(errGateway)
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
	res, err := evals.Record(ctx, evals.Options{Asker: client.Fresh(), Count: counter.Count, Budget: config.DefaultChunkTokens,
		Samples: *samples, Parallel: *parallel, Progress: stdout, Limits: &limits}, cases, set, team.Model, team.ReasoningEffort)
	if err != nil {
		return fail(fmt.Errorf("%w; no result stored", err))
	}
	res.Write(stdout)
	if !res.Complete() {
		_ = res.Exit(stderr)
		answered, of := res.Scans()
		return fail(fmt.Errorf("%d of %d scans answered; a run is kept from %d; no result stored", answered, of, evals.MinAnswered(of)))
	}
	name, err := dir.Write(res, started)
	if err != nil {
		return fail(fmt.Errorf("the result could not be stored: %w", err))
	}
	code := res.Exit(stderr)
	_, _ = fmt.Fprintf(stdout, "\nresult: evals/%s in the data directory, shown on the Evals page\n", name)
	return code
}

// What is wrong with the configuration, by its kind alone: the errors behind
// these hold paths, slugs, repositories, variables and their values. The
// service logs them.
var (
	errEnv       = errors.New("an environment variable of the instance is not valid; the service's log says which, at its start")
	errTeamsFile = errors.New("the teams file is missing or not valid; the service's log says why, at its start")
	errDisabled  = errors.New("-team: the team is disabled; the service's log says why, at its start (team_disabled)")
	errGateway   = errors.New("the gateway's settings (LLMWIRE_LITELLM_*) are not valid or lack the team's model, and the given key is good only there")
	errNoTeam    = errors.New("-team: no such team; the service's log names those it has, at its start (team_ready, team_disabled)")
)

// evalsKey is the key given with the call, never "": without one llmwire would
// fall back to the gateway key the teams share. A blank variable counts as none
// beside -key-stdin.
func evalsKey(fromStdin bool, stdin io.Reader, lookup func(string) (string, bool)) (string, error) {
	key, set := lookup(config.EnvEvalsLLMKey)
	key = strings.TrimSpace(key)
	switch {
	case fromStdin && key != "":
		return "", errors.New("two keys given: use either -key-stdin or " + config.EnvEvalsLLMKey)
	case !fromStdin && !set:
		return "", errors.New("no key given: a run needs its own gateway key, on stdin with -key-stdin or in " + config.EnvEvalsLLMKey + "; a team's is never used")
	case !fromStdin && key == "":
		return "", errors.New("the key in " + config.EnvEvalsLLMKey + " is empty")
	case !fromStdin:
		return key, nil
	}
	const longest = 64 << 10
	line, err := bufio.NewReader(io.LimitReader(stdin, longest)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", errors.New("the key could not be read from stdin")
	}
	if key = strings.TrimSpace(line); key == "" {
		return "", errors.New("the key on stdin is empty; kubectl exec and docker exec pass stdin on only with -i")
	}
	return key, nil
}

// teamOf is the enabled team slug names.
func teamOf(cfg *config.Config, slug string) (*config.Team, error) {
	for _, t := range cfg.Teams {
		if t.Slug == slug {
			return t, nil
		}
	}
	if _, ok := cfg.Disabled[slug]; ok {
		return nil, errDisabled
	}
	return nil, errNoTeam
}
