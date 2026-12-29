package app

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	kitauth "github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/logging"
	"golang.org/x/oauth2"

	"github.com/trick77/maloney/internal/auth"
	"github.com/trick77/maloney/internal/config"
)

const (
	// OIDCDiscoveryTimeout bounds one read of the provider's discovery
	// document. The first one holds up the start.
	OIDCDiscoveryTimeout = 15 * time.Second
	// OIDCRequestTimeout bounds every single request to the provider, the
	// code exchange and the key fetch above all.
	OIDCRequestTimeout = 30 * time.Second
	// OIDCRetryFirst is the wait after the first failed discovery; it doubles
	// with each further one.
	OIDCRetryFirst = 30 * time.Second
	// OIDCRetryMax is the longest wait between two discoveries.
	OIDCRetryMax = 5 * time.Minute
)

// connectOIDC puts cfg's OIDC provider into p, nothing without one. A
// provider that is down must not take the scans, the webhook and the admin
// token's login down with it: the discovery is then tried again in the
// background until it succeeds or ctx ends. The returned channel is closed
// once nothing runs anymore.
func connectOIDC(ctx context.Context, cfg *config.Config, p *auth.Provider, client *http.Client, opt Options,
	log *slog.Logger) <-chan struct{} {
	done := make(chan struct{})
	if !cfg.OIDCEnabled() {
		close(done)
		return done
	}
	discover := func() error {
		flow, err := discoverOIDC(ctx, cfg, opt.OIDC, client)
		if err != nil {
			return err
		}
		p.Store(flow)
		log.Info("oidc_ready", "issuer", cfg.OIDCIssuer, "redirect", cfg.OIDCRedirectURL())
		return nil
	}
	err := discover()
	if err == nil {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		for delay := OIDCRetryFirst; ; delay = min(delay*2, OIDCRetryMax) {
			if ctx.Err() != nil {
				return
			}
			log.Warn("oidc_discovery_failed", "issuer", cfg.OIDCIssuer, "retry_in", delay, "login", "admin token only",
				logging.Err(err))
			if !opt.OIDCWait(ctx, delay) {
				return
			}
			if err = discover(); err == nil {
				return
			}
		}
	}()
	return done
}

// discoverOIDC is the flow with cfg's provider. A nil backend reads the
// issuer's discovery document, a network call.
func discoverOIDC(ctx context.Context, cfg *config.Config, backend kitauth.Backend, client *http.Client) (*kitauth.OIDC, error) {
	oidcCfg := auth.OIDCConfig(cfg.OIDCIssuer, cfg.OIDCClientID, cfg.OIDCClientSecret, cfg.OIDCRedirectURL())
	if backend != nil {
		return kitauth.NewOIDCWithBackend(backend, oidcCfg), nil
	}
	ctx, cancel := context.WithTimeout(ctx, OIDCDiscoveryTimeout)
	defer cancel()
	// go-oidc keeps this context's client for the key fetches and drops its
	// deadline. They are shared and ignore cancellation: without the client's
	// timeout one stalled fetch blocks every later callback.
	return kitauth.NewOIDC(context.WithValue(ctx, oauth2.HTTPClient, client), oidcCfg)
}

// oidcClient is the client for the OIDC provider: the default transport's
// settings (proxy variables included) and a timeout.
func oidcClient() *http.Client {
	c := &http.Client{Timeout: OIDCRequestTimeout}
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		c.Transport = t.Clone()
	}
	return c
}
