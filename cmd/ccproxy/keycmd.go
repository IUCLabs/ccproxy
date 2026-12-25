package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/IUCLabs/ccproxy/internal/exchange"
	"github.com/IUCLabs/ccproxy/internal/keyclient"
	"github.com/IUCLabs/ccproxy/internal/vault"
)

var keyEnvVars = []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"}

type keyDeps struct {
	getenv     func(string) string
	environ    func() []string
	exec       func(argv0 string, argv, env []string) error
	lookPath   func(string) (string, error)
	executable func() (string, error)
	vaultHTTP  func(allowInsecure bool) (*http.Client, error)
}

func newKeyCmd() *cobra.Command {
	return newKeyCmdWith(keyDeps{
		getenv:     os.Getenv,
		environ:    os.Environ,
		exec:       syscall.Exec,
		lookPath:   exec.LookPath,
		executable: os.Executable,
		vaultHTTP:  vault.HTTPClient,
	})
}

type keyOpts struct {
	deps    keyDeps
	role    string
	ttl     string
	timeout time.Duration
}

func newKeyCmdWith(d keyDeps) *cobra.Command {
	o := &keyOpts{deps: d}
	cmd := &cobra.Command{
		Use:   "key",
		Short: "Get a ccproxy key for this pod and hand it to Claude Code.",
		Long: "Get a ccproxy key for this pod: log in to Vault with the service-account token\n" +
			"(skipped when VAULT_TOKEN is set), read a Vault identity token and exchange it\n" +
			"at CCPROXY_URL for a key of CCPROXY_ROLE.\n\n" +
			"Environment: VAULT_ADDR, VAULT_TOKEN, VAULT_CACERT and the other VAULT_* client\n" +
			"variables, VAULT_K8S_MOUNT (default " + keyclient.DefaultK8sMount + "), VAULT_K8S_ROLE (default " +
			keyclient.DefaultK8sRole + "),\nVAULT_K8S_TOKEN_PATH (default " + keyclient.ProjectedToken + ", then " +
			keyclient.ServiceAccount + "),\nCCPROXY_OIDC_ROLE (default " + keyclient.DefaultOIDCRole + "), CCPROXY_URL, CCPROXY_ROLE.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath())
			}
			cmd.SetOut(cmd.ErrOrStderr())
			return cmd.Help()
		},
	}
	pf := cmd.PersistentFlags()
	pf.StringVar(&o.role, "role", "", "ccproxy role to ask for (default $CCPROXY_ROLE)")
	pf.StringVar(&o.ttl, "ttl", "", "key lifetime such as 8h; default the role's ttl, capped at its max_ttl")
	pf.DurationVar(&o.timeout, "timeout", keyclient.DefaultTimeout, "longest time for login, identity token and exchange together")
	cmd.AddCommand(o.printCmd(), o.execCmd(), o.installCmd())
	return cmd
}

func (o *keyOpts) fetch(cmd *cobra.Command) (keyclient.Config, exchange.Response, error) {
	cfg, err := keyclient.FromEnv(o.deps.getenv)
	if err != nil {
		return cfg, exchange.Response{}, err
	}
	if o.role != "" {
		cfg.Role = o.role
	}
	cfg.TTL, cfg.Timeout = o.ttl, o.timeout
	if err := cfg.Validate(); err != nil {
		return cfg, exchange.Response{}, err
	}
	vc, err := o.deps.vaultHTTP(cfg.AllowInsecureHTTP)
	if err != nil {
		return cfg, exchange.Response{}, &keyclient.StageError{Stage: keyclient.StageConfig, Err: err}
	}
	proxy := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := &keyclient.Client{Vault: vc, Proxy: proxy}
	key, err := c.Fetch(cmd.Context(), cfg)
	return cfg, key, err
}

func keyEnv(baseURL, key string) map[string]string {
	return map[string]string{"ANTHROPIC_BASE_URL": baseURL, "ANTHROPIC_API_KEY": key, "ANTHROPIC_AUTH_TOKEN": key}
}

func (o *keyOpts) printCmd() *cobra.Command {
	var env bool
	cmd := &cobra.Command{
		Use:   "print",
		Short: "Print the key, or with --env shell export lines for Claude Code.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, key, err := o.fetch(cmd)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if !env {
				_, err = fmt.Fprintln(out, key.Key)
				return err
			}
			vals := keyEnv(cfg.ProxyURL, key.Key)
			var b strings.Builder
			for _, k := range keyEnvVars {
				fmt.Fprintf(&b, "export %s=%s\n", k, shellQuote(vals[k]))
			}
			_, err = io.WriteString(out, b.String())
			return err
		},
	}
	cmd.Flags().BoolVar(&env, "env", false, "print export lines for ANTHROPIC_BASE_URL, ANTHROPIC_API_KEY and ANTHROPIC_AUTH_TOKEN")
	return cmd
}

func (o *keyOpts) execCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "exec -- command [args...]",
		Short: "Run a command, replacing this process, with the key in its environment.",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := o.deps.lookPath(args[0])
			if err != nil {
				return err
			}
			cfg, key, err := o.fetch(cmd)
			if err != nil {
				return err
			}
			env := mergeEnv(o.deps.environ(), keyEnv(cfg.ProxyURL, key.Key))
			if err := o.deps.exec(path, args, env); err != nil {
				return fmt.Errorf("exec %s: %w", args[0], err)
			}
			return nil
		},
	}
	cmd.Flags().SetInterspersed(false)
	return cmd
}

func mergeEnv(base []string, set map[string]string) []string {
	out := make([]string, 0, len(base)+len(set))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if _, ok := set[k]; !ok {
			out = append(out, kv)
		}
	}
	for _, k := range keyEnvVars {
		if v, ok := set[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func (o *keyOpts) installCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "install DIR",
		Short: "Copy this binary to DIR/ccproxy, for an init container to share it with Claude Code's container.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			src, err := o.deps.executable()
			if err != nil {
				return fmt.Errorf("install: find own binary: %w", err)
			}
			dst := filepath.Join(args[0], "ccproxy")
			if err := copyExecutable(src, dst); err != nil {
				return fmt.Errorf("install: %w", err)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), dst)
			return err
		},
	}
}

func copyExecutable(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".ccproxy-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = io.Copy(tmp, in); err != nil {
		return err
	}
	if err = tmp.Chmod(0o755); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
