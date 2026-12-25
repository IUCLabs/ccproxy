// Command ccproxy is an Anthropic-compatible proxy that issues virtual API keys
// backed by Claude subscriptions.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/devconfig"
	"github.com/IUCLabs/ccproxy/internal/exchange"
	"github.com/IUCLabs/ccproxy/internal/identity"
	"github.com/IUCLabs/ccproxy/internal/keyauth"
	"github.com/IUCLabs/ccproxy/internal/lastused"
	"github.com/IUCLabs/ccproxy/internal/metrics"
	"github.com/IUCLabs/ccproxy/internal/proxy"
	"github.com/IUCLabs/ccproxy/internal/server"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

var version = "dev"

var _ proxy.TokenInvalidator = (*vault.Client)(nil)

var errNoKeySource = errors.New("no key source configured")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// a second signal kills the process instead of waiting for the drain
	context.AfterFunc(ctx, stop)

	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:          "ccproxy",
		Short:        "Anthropic-compatible proxy for Claude subscriptions.",
		Version:      version,
		SilenceUsage: true,
	}
	root.SetVersionTemplate("{{.Version}}\n")
	root.AddCommand(newServeCmd())
	root.AddCommand(newAdminCmd())
	root.AddCommand(newKeyCmd())
	return root
}

func newServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run the proxy server.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			log := slog.New(slog.NewJSONHandler(cmd.OutOrStdout(), nil))
			cfg, err := config.Load()
			if err != nil {
				return err
			}
			var m *metrics.Metrics
			if cfg.MetricsAddr != "" {
				m = metrics.New()
				if cfg.PricingFile != "" {
					pricing, err := metrics.LoadPricing(cfg.PricingFile)
					if err != nil {
						return err
					}
					m.SetPricing(pricing)
				}
			}

			if cfg.DB.Enabled() && cfg.DevConfigFile != "" {
				return errors.New("DEV_CONFIG_FILE is for development without a database; unset it when DB_HOST is set")
			}
			keys := &devconfig.Static{}
			if cfg.DevConfigFile != "" {
				if keys, err = devconfig.Load(cfg.DevConfigFile); err != nil {
					return fmt.Errorf("dev config: %w", err)
				}
			}
			var tokens proxy.TokenSource = keys
			var vc *vault.Client
			if cfg.Vault.Addr != "" {
				if keys.HasToken() {
					return errors.New("dev config: subscription.oauth_token must be omitted when VAULT_ADDR is set")
				}
				if vc, err = vault.New(cfg.Vault, log); err != nil {
					return err
				}
				vc.SetMetrics(m)
				tokens = vc
			} else if cfg.DevConfigFile != "" && !keys.HasToken() {
				return errors.New("dev config: subscription.oauth_token is required unless VAULT_ADDR is set")
			}
			var vaultReady, dbReady func() error
			if vc != nil {
				vaultReady = vc.Ready
			}
			var auth proxy.Authenticator = keys
			var db *dbOpener
			var used *lastused.Recorder
			if cfg.DB.Enabled() {
				db = newDBOpener(openDBAttempt(cfg.DB, vc, openStore, log), log)
				db.m = m
				dbReady = db.Ready
				used = lastused.New(db.toucher, log, lastused.Options{})
				auth = keyauth.New(db, log, keyauth.Options{Used: used.Used, Metrics: m})
			}
			keysHandler, err := newKeysHandler(cfg, db, m, log)
			if err != nil {
				return err
			}
			adminHandler, err := newAdminHandler(cfg, db, log)
			if err != nil {
				return err
			}
			hasKeySource := cfg.DevConfigFile != "" || db != nil
			ready := readiness(hasKeySource, vaultReady, dbReady)
			popts := proxyOptions(cfg.Failover)
			popts.Metrics = m
			api, err := proxy.New(cfg.UpstreamURL, auth, tokens, log, popts)
			if err != nil {
				return err
			}

			ln, err := net.Listen("tcp", cfg.ListenAddr)
			if err != nil {
				return fmt.Errorf("listen: %w", err)
			}
			var metricsLn net.Listener
			metricsAddr := ""
			if cfg.MetricsAddr != "" {
				if metricsLn, err = net.Listen("tcp", cfg.MetricsAddr); err != nil {
					_ = ln.Close()
					return fmt.Errorf("metrics listen: %w", err)
				}
				metricsAddr = metricsLn.Addr().String()
			}
			log.Info("ccproxy listening", "version", version, "addr", ln.Addr().String(), "metrics_addr", metricsAddr)
			if !hasKeySource {
				log.Warn("neither DB_HOST nor DEV_CONFIG_FILE set; every API request will be rejected")
			}
			opts := server.Options{DrainTimeout: cfg.DrainTimeout, Ready: ready, Keys: keysHandler, Admin: adminHandler}
			return runServe(cmd.Context(), vc, db, func(ctx context.Context) error {
				if metricsLn != nil {
					// deferred, so /metrics stays up through the drain
					defer serveMetrics(ctx, metricsLn, m, log)()
				}
				if db != nil && m != nil {
					defer newDBGauges(db, m, log).start(ctx)()
				}
				if db != nil {
					// deferred, so both stop after the server drains and before the store closes
					defer used.Start(ctx)()
					defer newKeyReaper(db.purger, cfg.Reaper, log).start(ctx)()
				}
				return server.Serve(ctx, ln, api, opts)
			})
		},
	}
}

func proxyOptions(f config.Failover) proxy.Options {
	o := proxy.Options{Cooldown: f.Cooldown, MaxCooldown: f.MaxCooldown, MaxReplayBody: f.MaxBodyBytes, ReplayBudget: f.BodyBudgetBytes}
	if o.MaxReplayBody == 0 {
		o.MaxReplayBody = -1
	}
	return o
}

// serveMetrics serves /metrics on ln until the returned func is called, which
// stops it and waits.
func serveMetrics(ctx context.Context, ln net.Listener, m *metrics.Metrics, log *slog.Logger) (stop func()) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := metrics.Serve(ctx, ln, m); err != nil {
			log.Error("metrics server failed", "err", err)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// newKeysHandler returns the key exchange handler, or nil when OIDC is off.
func newKeysHandler(cfg config.Config, db *dbOpener, m *metrics.Metrics, log *slog.Logger) (http.Handler, error) {
	if !cfg.OIDC.Enabled() {
		return nil, nil
	}
	if db == nil {
		return nil, errors.New("OIDC_ISSUER_URL is set but DB_HOST is not: issued keys are kept in the database")
	}
	client, err := vault.HTTPClient(cfg.Vault.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	v, err := identity.New(cfg.OIDC.IssuerURL, cfg.OIDC.Audience, identity.Options{HTTPClient: client})
	if err != nil {
		return nil, err
	}
	return exchange.New(v, db, log, exchange.Options{Metrics: m}), nil
}

// runServe runs Vault's and the database's background loops beside serve and
// stops them when serve returns, whether on shutdown or on its own error.
func runServe(ctx context.Context, vc *vault.Client, db *dbOpener, serve func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if vc != nil {
		go vc.Run(ctx)
	}
	if db != nil {
		go db.Run(ctx)
		defer func() {
			cancel()
			db.Close()
		}()
	}
	return serve(ctx)
}
