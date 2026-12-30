// Command maloney audits a team's repositories for security vulnerabilities
// on a daily schedule.
//
//	maloney serve         run the service (default)
//	maloney evals         score the prompts with a team's model and a key of your own (paid calls)
//	maloney version       print the version and exit
//	maloney -healthcheck  probe /readyz, exit 0 on a 2xx (the container healthcheck)
//
// kit's /healthz and /readyz answer a loopback caller only, so the probe runs
// inside the container: an exec probe, never an HTTP one.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"time"
	_ "time/tzdata" // TZ loads whatever zoneinfo the image ships, or none

	"github.com/trick77/ship/kit/env"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/maloney/internal/app"
	"github.com/trick77/maloney/internal/config"
)

const usage = "usage: maloney [serve|evals [-team <slug>] -key-stdin|version|-healthcheck]"

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

// dispatch runs one command and returns the process exit code.
func dispatch(args []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "serve":
		ctx, stop := run.Context(context.Background())
		defer stop()
		if err := serve(ctx, config.OSLookup); err != nil {
			slog.Error("startup aborted", logging.Err(err))
			return 1
		}
		slog.Info("stopped")
		return 0
	case "evals":
		ctx, stop := run.Context(context.Background())
		defer stop()
		return runEvals(ctx, args[1:], os.Stdin, stdout, stderr, config.OSLookup, time.Now)
	case "version":
		_, _ = fmt.Fprintln(stdout, version.String())
		return 0
	case "-healthcheck":
		return healthcheck(os.Getenv)
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stderr, usage)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "maloney: unknown command %q\n%s\n", cmd, usage)
		return 2
	}
}

// healthcheck probes /readyz over loopback: readiness pings the database, so
// 0 means the process both listens and reaches its store.
func healthcheck(getenv func(string) string) int {
	addr := env.New(getenv).String(config.EnvAddr, config.DefaultAddr)
	return httpx.Healthcheck(httpx.LocalURL(addr, "/readyz"))
}

// serve loads the configuration, builds the service (app.New) and serves it
// with the daily scan until ctx ends.
func serve(ctx context.Context, lookup func(string) (string, bool)) error {
	// Info until the config says otherwise: a config fault must be legible.
	logOpts := logging.Options{Format: logging.ECS, Service: "maloney", LevelVar: config.EnvLogLevel}
	if _, err := logging.Setup(logOpts); err != nil {
		return err
	}
	cfg, err := config.Load(lookup)
	if err != nil {
		return err
	}
	logOpts.Level = cfg.LogLevel
	if _, err := logging.Setup(logOpts); err != nil {
		return err
	}
	slog.Info("starting", "version", version.String(), "data_dir", cfg.DataDir,
		"teams", len(cfg.Teams), "disabled", len(cfg.Disabled), "oidc", cfg.OIDCEnabled())
	for _, t := range cfg.Teams {
		slog.Info("team_ready", "team", t.Slug, "security_scan", t.SecurityScan)
	}

	a, err := app.New(ctx, cfg, app.Options{Lookup: lookup})
	if err != nil {
		return err
	}
	defer func() { _ = a.Close() }()

	return a.Serve(ctx, httpx.NewServer(cfg.Addr, a.Handler), func(net.Addr) {
		slog.Info("started", "addr", cfg.Addr)
	})
}
