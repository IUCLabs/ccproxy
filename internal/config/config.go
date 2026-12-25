// Package config loads ccproxy server configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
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

// Postgres defaults. verify-full checks the server certificate and host name;
// point PGSSLROOTCERT at a private CA.
const (
	DefaultDBPort    = 5432
	DefaultDBSSLMode = "verify-full"
)

// sslModes are the libpq sslmode values.
var sslModes = map[string]bool{
	"disable": true, "allow": true, "prefer": true, "require": true, "verify-ca": true, "verify-full": true,
}

// DefaultMetricsAddr is where /metrics is served unless METRICS_ADDR is set.
const DefaultMetricsAddr = ":9090"

// DefaultDrainTimeout reuses Claude Code's default API_TIMEOUT_MS (10 minutes), its per-attempt wait for response headers.
const DefaultDrainTimeout = 10 * time.Minute

// Config is the resolved server configuration.
type Config struct {
	ListenAddr string
	// MetricsAddr serves /metrics on its own listener; empty disables it.
	MetricsAddr string
	// PricingFile optionally adds to or replaces the built-in model prices.
	PricingFile   string
	UpstreamURL   string
	DevConfigFile string
	// DrainTimeout bounds how long shutdown waits for requests in flight.
	DrainTimeout time.Duration
	Vault        Vault
	DB           DB
	Reaper       Reaper
	OIDC         OIDC
	Failover     Failover
}

// DB configures the Postgres store; an empty Host disables it. The username
// and password come from Vault.
type DB struct {
	Host    string
	Port    int
	Name    string
	SSLMode string
}

// Enabled reports whether the Postgres store is configured.
func (d DB) Enabled() bool { return d.Host != "" }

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
		MetricsAddr:   DefaultMetricsAddr,
		UpstreamURL:   getenv("UPSTREAM_URL", "https://api.anthropic.com"),
		DevConfigFile: os.Getenv("DEV_CONFIG_FILE"),
		PricingFile:   os.Getenv("PRICING_FILE"),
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
		DB: DB{
			Host:    os.Getenv("DB_HOST"),
			Port:    DefaultDBPort,
			Name:    os.Getenv("DB_NAME"),
			SSLMode: getenv("DB_SSLMODE", DefaultDBSSLMode),
		},
	}
	if v, ok := os.LookupEnv("METRICS_ADDR"); ok {
		c.MetricsAddr = v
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
	if err := c.loadDB(); err != nil {
		return Config{}, err
	}
	if err := c.loadReaper(); err != nil {
		return Config{}, err
	}
	if err := c.loadOIDC(); err != nil {
		return Config{}, err
	}
	if err := c.loadFailover(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c *Config) loadDB() error {
	if v := os.Getenv("DB_PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("DB_PORT %q: want a port between 1 and 65535", v)
		}
		c.DB.Port = p
	}
	if !sslModes[c.DB.SSLMode] {
		return fmt.Errorf("DB_SSLMODE %q: want disable, allow, prefer, require, verify-ca or verify-full", c.DB.SSLMode)
	}
	if !c.DB.Enabled() {
		return nil
	}
	if !validHost(c.DB.Host) {
		return fmt.Errorf("DB_HOST %q: want a host name or IP address, without port or scheme", c.DB.Host)
	}
	if c.DB.Name == "" {
		return errors.New("DB_NAME is required when DB_HOST is set")
	}
	if c.Vault.Addr == "" {
		return errors.New("DB_HOST is set but VAULT_ADDR is not: database credentials come from Vault")
	}
	if c.Vault.DBCredentialsPath == "" {
		return errors.New("DB_HOST is set but VAULT_DB_CREDENTIALS_PATH is not: database credentials come from Vault")
	}
	return nil
}

// hostLabelRE matches one DNS label; underscores are allowed as some
// resolvers serve them.
var hostLabelRE = regexp.MustCompile(`^[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$`)

// validHost accepts an IP address or a DNS name, so a port, scheme, path or
// libpq host list in DB_HOST fails at startup instead of on every connect.
func validHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for l := range strings.SplitSeq(h, ".") {
		if !hostLabelRE.MatchString(l) {
			return false
		}
	}
	return true
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
