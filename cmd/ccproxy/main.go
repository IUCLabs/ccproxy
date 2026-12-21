// Command ccproxy is an Anthropic-compatible proxy that issues virtual API keys
// backed by Claude subscriptions.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/IUCLabs/ccproxy/internal/config"
	"github.com/IUCLabs/ccproxy/internal/devconfig"
	"github.com/IUCLabs/ccproxy/internal/proxy"
	"github.com/IUCLabs/ccproxy/internal/server"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

var version = "dev"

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
				tokens = vc
			} else if cfg.DevConfigFile != "" && !keys.HasToken() {
				return errors.New("dev config: subscription.oauth_token is required unless VAULT_ADDR is set")
			}
			ready := func() error {
				if cfg.DevConfigFile == "" {
					return errNoKeySource
				}
				if vc != nil {
					return vc.Ready()
				}
				return nil
			}
			api, err := proxy.New(cfg.UpstreamURL, keys, tokens, log)
			if err != nil {
				return err
			}

			ln, err := net.Listen("tcp", cfg.ListenAddr)
			if err != nil {
				return fmt.Errorf("listen: %w", err)
			}
			log.Info("ccproxy listening", "version", version, "addr", ln.Addr().String())
			if cfg.DevConfigFile == "" {
				log.Warn("DEV_CONFIG_FILE not set; every API request will be rejected")
			}
			if vc != nil {
				go vc.Run(cmd.Context())
			}
			return server.Serve(cmd.Context(), ln, api, server.Options{DrainTimeout: cfg.DrainTimeout, Ready: ready})
		},
	}
}
