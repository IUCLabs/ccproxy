// Package config loads ccproxy server configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

// Vault defaults; the KV paths follow the deployment's layout and are overridable.
const (
	DefaultVaultK8sRole           = "ccproxy"
	DefaultVaultK8sMount          = "kubernetes"
	DefaultVaultK8sTokenPath      = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	DefaultVaultKVMount           = "kv"
	DefaultVaultSubscriptionsPath = "service/ccproxy/subscriptions"
	DefaultVaultCacheTTL          = 5 * time.Minute
	DefaultVaultRequestTimeout    = 10 * time.Second
)

// DefaultDrainTimeout reuses Claude Code's default API_TIMEOUT_MS (10 minutes), its per-attempt wait for response headers.
const DefaultDrainTimeout = 10 * time.Minute

// Config is the resolved server configuration.
type Config struct {
	ListenAddr    string
	UpstreamURL   string
	DevConfigFile string
	// DrainTimeout bounds how long shutdown waits for requests in flight.
	DrainTimeout time.Duration
	Vault        Vault
}

// Vault configures ccproxy's own Vault access; an empty Addr disables it.
type Vault struct {
	Addr      string
	K8sRole   string
	K8sMount  string
	TokenPath string
	KVMount   string
	// SubscriptionsPath is the KV path under which each subscription's setup-token lives.
	SubscriptionsPath string
	// DBCredentialsPath is the optional KV path of the Postgres username and password.
	DBCredentialsPath string
	CacheTTL          time.Duration
	// RequestTimeout bounds each login and each secret read, retries included.
	RequestTimeout time.Duration
	// AllowInsecureHTTP permits an http:// VAULT_ADDR and VAULT_SKIP_VERIFY=true.
	AllowInsecureHTTP bool
}

// Load reads configuration from the environment, applying defaults.
func Load() (Config, error) {
	c := Config{
		ListenAddr:    getenv("LISTEN_ADDR", ":8000"),
		UpstreamURL:   getenv("UPSTREAM_URL", "https://api.anthropic.com"),
		DevConfigFile: os.Getenv("DEV_CONFIG_FILE"),
		DrainTimeout:  DefaultDrainTimeout,
		Vault: Vault{
			Addr:              os.Getenv("VAULT_ADDR"),
			K8sRole:           getenv("VAULT_K8S_ROLE", DefaultVaultK8sRole),
			K8sMount:          getenv("VAULT_K8S_MOUNT", DefaultVaultK8sMount),
			TokenPath:         getenv("VAULT_K8S_TOKEN_PATH", DefaultVaultK8sTokenPath),
			KVMount:           getenv("VAULT_KV_MOUNT", DefaultVaultKVMount),
			SubscriptionsPath: getenv("VAULT_SUBSCRIPTIONS_PATH", DefaultVaultSubscriptionsPath),
			DBCredentialsPath: os.Getenv("VAULT_DB_CREDENTIALS_PATH"),
			CacheTTL:          DefaultVaultCacheTTL,
			RequestTimeout:    DefaultVaultRequestTimeout,
		},
	}
	if v := os.Getenv("DRAIN_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("DRAIN_TIMEOUT %q: want a positive duration such as 10m", v)
		}
		c.DrainTimeout = d
	}
	insecure, err := strconv.ParseBool(getenv("VAULT_ALLOW_INSECURE_HTTP", "false"))
	if err != nil {
		return Config{}, errors.New("VAULT_ALLOW_INSECURE_HTTP must be true or false")
	}
	c.Vault.AllowInsecureHTTP = insecure
	if v := os.Getenv("VAULT_CACHE_TTL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("VAULT_CACHE_TTL %q: want a positive duration such as 5m", v)
		}
		c.Vault.CacheTTL = d
	}
	if v := os.Getenv("VAULT_REQUEST_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("VAULT_REQUEST_TIMEOUT %q: want a positive duration such as 10s", v)
		}
		c.Vault.RequestTimeout = d
	}
	return c, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
