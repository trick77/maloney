// Package app builds the service from its configuration: the store, the
// boot checks, one forge client (Bitbucket or GitHub) and one model client
// per team, the daily scan runner and the HTTP surface (onboarding, webhook,
// probes, and the status page behind its login). main serves it; the
// end-to-end tests build it the same way.
package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	kitrun "github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/maloney/internal/api"
	"github.com/trick77/maloney/internal/auth"
	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/github"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/onboarding"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/run"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/status"
	"github.com/trick77/maloney/internal/store"
	"github.com/trick77/maloney/internal/webhook"
)

// ShutdownTimeout bounds the drain of in-flight requests after SIGTERM.
const ShutdownTimeout = 15 * time.Second

// ClonesDir is the clones' directory inside the data dir.
const ClonesDir = "clones"

// Options are what the process supplies besides the configuration. The zero
// value is production.
type Options struct {
	// Lookup is the environment llmwire reads (the gateway's URL, models
	// and shared key); nil is the process environment.
	Lookup func(string) (string, bool)
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Sleep is the runner's wait between scan days; nil is kit's run.Sleep.
	Sleep func(ctx context.Context, d time.Duration) bool
	// Log nil is slog.Default().
	Log *slog.Logger
	// GitBin is the git binary; "" looks git up on PATH.
	GitBin string
	// Count counts tokens; nil is the tiktoken counter.
	Count func(string) int
	// OIDC is the provider beside the admin token's login, used when cfg
	// names one; nil discovers cfg.OIDCIssuer. Tests pass a fake.
	OIDC kitauth.Backend
	// OIDCWait is the wait before the next discovery of a provider that did
	// not answer, false once ctx ended; nil is kit's run.Sleep.
	OIDCWait func(ctx context.Context, d time.Duration) bool
}

// App is the built service.
type App struct {
	// Config is the configuration as served: a team whose model client
	// could not be built has moved from Teams to Disabled.
	Config *config.Config
	DB     *sql.DB
	Runner *run.Runner
	// Handler is the one mux: probes, in bitbucket mode onboarding and the
	// webhook, the login and the status page, whose tabs need a session.
	Handler http.Handler
	log     *slog.Logger
	// stopOIDC ends the search for the OIDC provider and waits for its end.
	stopOIDC func()
}

// New opens and migrates the store under cfg.DataDir, runs the boot checks,
// builds every team's clients and wires the runner and the handler. A team
// whose model client cannot be built is disabled (team_disabled, as a
// teams.yaml fault); a claim another team's teams.yaml block holds aborts. In
// github mode the unusable model aborts: its one team disabled, nothing would
// be left to run. Close releases the store and ends what runs in the background.
func New(ctx context.Context, cfg *config.Config, opt Options) (*App, error) {
	log := opt.Log
	if log == nil {
		log = slog.Default()
	}
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	gitBin := opt.GitBin
	if gitBin == "" {
		var err error
		if gitBin, err = exec.LookPath("git"); err != nil {
			return nil, fmt.Errorf("git binary: %w", err)
		}
	}
	// 0750: the directory holds the database and the clones.
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, err
	}
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return nil, err
	}
	a, err := build(ctx, cfg, db, opt, log, now, gitBin)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return a, nil
}

func build(ctx context.Context, cfg *config.Config, db *sql.DB, opt Options, log *slog.Logger, now func() time.Time,
	gitBin string) (*App, error) {
	if opt.OIDCWait == nil {
		opt.OIDCWait = kitrun.Sleep
	}
	provider, client := new(auth.Provider), oidcClient()
	login, err := auth.New(auth.Options{AdminToken: cfg.AdminToken, Provider: provider, Client: client, Log: log})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", config.EnvAdminToken, err)
	}
	if err := store.Migrate(ctx, db); err != nil {
		return nil, err
	}
	claims := store.NewClaims(db)
	// Not in github mode: claims an earlier bitbucket mode left in the data
	// dir would abort the boot over a teams.yaml nobody reads, and POST
	// /onboard, the way to remove them, is off.
	if !cfg.GitHubMode() {
		if err := checkClaims(ctx, claims, cfg.Teams, log); err != nil {
			return nil, err
		}
	}
	served, models, err := buildModels(cfg, opt.Lookup, log)
	if err != nil {
		return nil, err
	}

	clones := filepath.Join(cfg.DataDir, ClonesDir)
	git := gitrepo.New(gitBin, clones, cfg.Scan.CloneMaxBytes).WithCAFile(cfg.GitCAFile)
	if err := pruneClones(ctx, db, clones, log); err != nil {
		return nil, err
	}

	forges := newClients(log)
	forges.onFailure = func(ctx context.Context, f forge.Failure) {
		if err := store.InsertForgeError(context.WithoutCancel(ctx), db, store.ForgeError{TeamSlug: f.Team, ScanID: f.ScanID,
			Method: f.Method, Status: f.Status}, now()); err != nil {
			log.WarnContext(ctx, "forge_error_record_failed", "team", f.Team, logging.Err(err))
		}
	}
	// None in github mode: its team is scan-only.
	var reporter run.Reporter
	if !cfg.GitHubMode() {
		reporter = report.New(report.Deps{
			DB:               db,
			Forge:            func(t *config.Team) (report.Forge, error) { return forges.get(t) },
			Clock:            clock(now),
			Log:              log,
			MaxCommentsPerPR: cfg.Scan.MaxCommentsPerPR,
		})
	}
	runner, err := run.New(run.Deps{
		DB:    db,
		Teams: served.Teams,
		Scan:  cfg.Scan,
		Git:   git,
		Forge: func(t *config.Team) (run.Forge, error) { return forges.get(t) },
		Model: func(t *config.Team) (scan.Asker, error) {
			if m, ok := models[t.Slug]; ok {
				return m, nil
			}
			return nil, fmt.Errorf("team %s has no model client", t.Slug)
		},
		Reporter: reporter,
		Log:      log,
		Now:      now,
		Sleep:    opt.Sleep,
		Count:    opt.Count,
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	httpx.Health(mux, log, httpx.Check{Name: "db", Run: db.PingContext})
	// Neither route in github mode: a claim would add repositories behind the
	// list's back, and no webhook is ever installed.
	if !cfg.GitHubMode() {
		// Holders are cfg.Teams, the list checkClaims reads, and cfg.Held: a
		// team disabled for its model or for a fault in its block still holds
		// its teams.yaml projects, so a claim on them, accepted now, would abort
		// the boot once the team is back.
		holders := append(slices.Clone(cfg.Teams), cfg.Held...)
		mux.Handle(api.OnboardRoute, api.Onboard(api.OnboardDeps{
			Teams: served.Teams, Disabled: served.Disabled, Holders: holders, PublicURL: cfg.PublicURL,
			Claims: claims, Log: log,
			Forge: func(t *config.Team) (api.Forge, error) { return forges.get(t) },
		}))
		mux.Handle(webhook.Route, webhook.Handler(webhook.Deps{
			Teams: served.Teams, Disabled: served.Disabled, DB: db, Claims: claims,
			Now: now, Log: log,
			Forge: func(t *config.Team) (webhook.Forge, error) { return forges.get(t) },
		}))
	}
	pageDeps := status.Deps{
		DB: db, Teams: served.Teams, Disabled: served.Disabled, Scan: cfg.Scan, Version: version.String(),
		Now: now, Repos: runner.Repos, Unlisted: runner.Unlisted,
		BrowseURL: func(t *config.Team, project, repo, path, commit string, line int) string {
			// The page lists findings without links rather than not at all.
			client, err := forges.get(t)
			if err != nil {
				return ""
			}
			return client.BrowseURL(project, repo, path, commit, line)
		},
		Evals: evals.NewDir(cfg.EvalsPath()),
		User:  auth.Username, LogoutPath: auth.PathLogout,
	}
	if cfg.GitHubMode() {
		pageDeps.Single = cfg.Teams[0]
	}
	page := status.Routes(pageDeps)
	tabs := login.Require(page)
	login.Mount(mux)
	for _, route := range []string{status.RoutePage, status.RouteFindings, status.RouteCost, status.RouteOperations, status.RouteEvals,
		status.RouteEvalsRun} {
		mux.Handle(route, tabs)
	}
	// Never behind the login: its page shows them to the logged-out.
	mux.Handle(status.RouteFont, page)
	mux.Handle(status.RouteIcon, page)
	handler := httpx.Chain(mux, httpx.Recover(log), httpx.AccessLog(log, httpx.AccessLogOptions{}))

	// Last: nothing after it can fail and leave it running.
	ctx, cancel := context.WithCancel(ctx)
	done := connectOIDC(ctx, cfg, provider, client, opt, log)
	stopOIDC := func() { cancel(); <-done }
	return &App{Config: served, DB: db, Runner: runner, Handler: handler, log: log, stopOIDC: stopOIDC}, nil
}

// Close ends the search for the OIDC provider and releases the store.
func (a *App) Close() error {
	a.stopOIDC()
	return a.DB.Close()
}

// Serve serves the handler on srv and runs the daily scan beside it until
// ctx ends or a shutdown signal arrives; then both stop and Serve returns
// once the runner is done. Either one ending on its own stops the other: a
// listener that cannot bind stops the runner, a runner that returns early
// stops the server, and Serve returns the cause. ready, if not nil, is called
// once the port is bound.
func (a *App) Serve(ctx context.Context, srv *http.Server, ready func(net.Addr)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ran := make(chan error, 1)
	go func() {
		err := a.Runner.Run(ctx)
		if err == nil && ctx.Err() == nil {
			err = errors.New("scan runner stopped")
		}
		if ctx.Err() == nil {
			a.log.Error("scan_runner_stopped", logging.Err(err))
		}
		ran <- err
		cancel()
	}()
	err := httpx.ServeReady(ctx, srv, ShutdownTimeout, ready)
	cancel()
	runErr := <-ran
	if errors.Is(err, context.DeadlineExceeded) {
		a.log.Warn("shutdown deadline passed, open connections cut")
		err = nil
	}
	return errors.Join(err, runErr)
}

// checkClaims refuses a stored claim that another team's teams.yaml block
// holds on the claim's server: both teams would scan it. A claim is refused
// when made against teams.yaml, so this is teams.yaml changed since, and as
// for two blocks claiming one repo the file is at fault.
//
// Claims a team made on another server than its current forge's are inert;
// each such team is logged once, claims_inert, with the count per server
// host (never the full url).
func checkClaims(ctx context.Context, claims *store.Claims, teams []*config.Team, log *slog.Logger) error {
	all, err := claims.All(ctx)
	if err != nil {
		return err
	}
	inert := onboarding.InertClaims(all, teams)
	for _, t := range teams {
		for _, srv := range slices.Sorted(maps.Keys(inert[t.Slug])) {
			host := "invalid url"
			if u, err := url.Parse(srv); err == nil && u.Host != "" {
				host = u.Host
			}
			log.Warn("claims_inert", "team", t.Slug, "count", inert[t.Slug][srv], "host", host,
				"reason", "claimed on another server than the one the team's forge block names")
		}
	}
	overlaps := onboarding.YAMLOverlaps(all, teams)
	if len(overlaps) == 0 {
		return nil
	}
	msgs := make([]string, len(overlaps))
	for i, o := range overlaps {
		msgs[i] = o.String()
	}
	return &config.TeamsFileError{Msg: "teams.yaml overlaps stored claims: " + strings.Join(msgs, "; ") +
		" (remove the claim with POST /onboard remove, or the scope from teams.yaml)"}
}

// ModelClient is a client for the team's model at its effort, lookup the
// environment llmwire reads. apiKey is the team's for its scans, the caller's
// for `maloney evals`.
func ModelClient(t *config.Team, apiKey string, lookup func(string) (string, bool), log *slog.Logger) (*llm.Client, error) {
	return llm.New(llm.Options{Model: t.Model, ReasoningEffort: t.ReasoningEffort, APIKey: apiKey,
		Env: lookup, Logger: log.With("team", t.Slug)})
}

// buildModels builds every enabled team's model client. A team whose client
// cannot be built (a model the gateway does not serve, no key) is disabled
// with the reason, logged as teams.yaml faults are; the error names
// variables, never a key's value. In github mode the fault is returned
// instead.
func buildModels(cfg *config.Config, lookup func(string) (string, bool), log *slog.Logger) (*config.Config, map[string]*llm.Client, error) {
	served := *cfg
	served.Teams = nil
	served.Disabled = maps.Clone(cfg.Disabled)
	if served.Disabled == nil {
		served.Disabled = map[string]string{}
	}
	models := map[string]*llm.Client{}
	for _, t := range cfg.Teams {
		c, err := ModelClient(t, t.APIKey, lookup, log)
		if err != nil && cfg.GitHubMode() {
			return nil, nil, fmt.Errorf("%s, %s: %w", config.EnvLLMModel, config.EnvLLMAPIKey, err)
		}
		if err != nil {
			reason := "model: " + err.Error()
			served.Disabled[t.Slug] = reason
			log.Error("team_disabled", "team", t.Slug, "reason", reason)
			continue
		}
		models[t.Slug] = c
		served.Teams = append(served.Teams, t)
	}
	return &served, models, nil
}

// pruneClones removes the clones under root that belong to no running scan:
// a crash leaves the clone of a scan it was working on, or of one it was
// fetching. Layout as gitrepo keeps it: <team>/<project>/<slug>.git.
func pruneClones(ctx context.Context, db *sql.DB, root string, log *slog.Logger) error {
	teams, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("clones: %w", err)
	}
	for _, t := range teams {
		if !t.IsDir() {
			continue
		}
		keep := ""
		running, err := store.RunningScan(ctx, db, t.Name())
		if err != nil {
			return err
		}
		if running != nil {
			keep = gitrepo.Repo{Team: running.TeamSlug, Project: running.Project, Slug: running.Repo}.String()
		}
		projects, err := os.ReadDir(filepath.Join(root, t.Name()))
		if err != nil {
			return fmt.Errorf("clones: %w", err)
		}
		for _, p := range projects {
			if !p.IsDir() {
				continue
			}
			repos, err := os.ReadDir(filepath.Join(root, t.Name(), p.Name()))
			if err != nil {
				return fmt.Errorf("clones: %w", err)
			}
			for _, r := range repos {
				repo := gitrepo.Repo{Team: t.Name(), Project: p.Name(), Slug: strings.TrimSuffix(r.Name(), ".git")}
				if repo.String() == keep && strings.HasSuffix(r.Name(), ".git") {
					continue
				}
				if err := os.RemoveAll(filepath.Join(root, t.Name(), p.Name(), r.Name())); err != nil {
					return fmt.Errorf("clones: %w", err)
				}
				log.Info("clone_orphan_removed", "team", t.Name(), "project", p.Name(), "repo", repo.Slug)
			}
		}
	}
	return nil
}

// clients holds one forge client per team, shared by the runner, the
// report, the webhook and onboarding: each holds a connection pool.
type clients struct {
	mu  sync.Mutex
	log *slog.Logger
	by  map[string]clientEntry
	// onFailure is told of every client's failed requests, nil for nobody;
	// set before the first get.
	onFailure forge.FailureFunc
}

type clientEntry struct {
	cfg    config.Forge
	client forge.Client
}

func newClients(log *slog.Logger) *clients {
	return &clients{log: log, by: map[string]clientEntry{}}
}

// get is the team's client, built on first use and kept while the team's
// forge settings stay the same.
func (c *clients) get(t *config.Team) (forge.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.by[t.Slug]; ok && e.cfg == t.Forge {
		return e.client, nil
	}
	var client interface {
		forge.Client
		OnFailure(fn forge.FailureFunc)
	}
	var err error
	switch t.Forge.Kind {
	case config.KindBitbucket, "":
		client, err = bitbucket.New(t.Slug, t.Forge, c.log)
	case config.KindGitHub:
		client, err = github.New(t.Slug, t.Forge, c.log)
	default:
		err = fmt.Errorf("team %s: unknown forge %q", t.Slug, t.Forge.Kind)
	}
	if err != nil {
		return nil, err
	}
	client.OnFailure(c.onFailure)
	c.by[t.Slug] = clientEntry{cfg: t.Forge, client: client}
	return client, nil
}

// clock is a func as report's Clock.
type clock func() time.Time

func (c clock) Now() time.Time { return c() }
