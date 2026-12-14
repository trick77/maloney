// Command fakes serves the stand-in Bitbucket and model gateway of package
// fakes, for local runs of maloney without a Bitbucket or a model. Never part
// of the release image.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "fakes:", err)
		os.Exit(1)
	}
}

// run parses args, seeds the repositories and serves until ctx ends or a
// shutdown signal arrives.
func run(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("fakes", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", ":9000", "listen address")
	public := fs.String("public-url", "", "base URL other processes reach this one at (clone links); empty: the request's host")
	dir := fs.String("dir", "fakes-data", "directory for the bare repositories")
	probe := fs.Bool("healthcheck", false, "probe a running fakes on -addr and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *probe {
		if httpx.Healthcheck(httpx.LocalURL(*addr, "/healthz")) != 0 {
			return errors.New("not healthy")
		}
		return nil
	}
	// The repositories' git must not see the caller's git config or a hook's
	// repository variables.
	gittest.Isolate()
	log := slog.New(slog.NewTextHandler(stderr, nil))
	f, err := fakes.New(fakes.Options{Dir: *dir, PublicURL: *public, Log: log})
	if err != nil {
		return err
	}
	log.Info("listening", "addr", *addr)
	return httpx.Serve(ctx, httpx.NewServer(*addr, f.Handler()), 5*time.Second)
}
