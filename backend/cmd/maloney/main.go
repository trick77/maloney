// Command maloney audits a team's Bitbucket Data Center repositories for
// security vulnerabilities on a daily schedule.
//
//	maloney serve         run the service (default)
//	maloney version       print the version and exit
//	maloney -healthcheck  probe /readyz, exit 0 on a 2xx (the container healthcheck)
//
// kit's /healthz and /readyz answer a loopback caller only, so the probe runs
// inside the container: an exec probe, never an HTTP one.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"
	_ "time/tzdata" // the distroless image ships no zoneinfo; TZ must load anyway

	"github.com/trick77/ship/kit/env"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

const usage = "usage: maloney [serve|version|-healthcheck]"

// shutdownTimeout bounds the drain of in-flight requests after SIGTERM.
const shutdownTimeout = 15 * time.Second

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
		return 0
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

// serve loads the configuration, opens and migrates the store and serves the
// probes until ctx ends.
func serve(ctx context.Context, lookup func(string) (string, bool)) error {
	// Info until the config says otherwise: a config fault must be legible.
	if _, err := logging.Setup(logging.Options{}); err != nil {
		return err
	}
	cfg, err := config.Load(lookup)
	if err != nil {
		return err
	}
	if _, err := logging.Setup(logging.Options{Level: cfg.LogLevel, LevelVar: config.EnvLogLevel}); err != nil {
		return err
	}
	slog.Info("starting maloney", "version", version.String(), "data_dir", cfg.DataDir,
		"teams", len(cfg.Teams), "disabled", len(cfg.Disabled))
	for _, t := range cfg.Teams {
		slog.Info("team_ready", "team", t.Slug, "security_scan", t.SecurityScan)
	}

	// 0750: the directory holds the database and, later, the clones.
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := store.Migrate(ctx, db); err != nil {
		return err
	}

	srv := httpx.NewServer(cfg.Addr, handler(db))
	slog.Info("listening", "addr", cfg.Addr)
	err = httpx.Serve(ctx, srv, shutdownTimeout)
	if errors.Is(err, context.DeadlineExceeded) {
		slog.Warn("shutdown deadline passed, open connections cut")
		return nil
	}
	return err
}

// handler is the service's mux: kit's probes, readiness pinging the store.
func handler(db *sql.DB) http.Handler {
	mux := http.NewServeMux()
	httpx.Health(mux, nil, httpx.Check{Name: "db", Run: db.PingContext})
	log := slog.Default()
	return httpx.Chain(mux, httpx.Recover(log), httpx.AccessLog(log, httpx.AccessLogOptions{}))
}
