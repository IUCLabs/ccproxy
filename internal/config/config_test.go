package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T) Config {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLoadListenAddr(t *testing.T) {
	for _, tc := range []struct{ name, env, want string }{
		{"default when empty", "", ":8000"},
		{"override", "127.0.0.1:9000", "127.0.0.1:9000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LISTEN_ADDR", tc.env)
			if got := load(t).ListenAddr; got != tc.want {
				t.Errorf("ListenAddr = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoadMetricsAddr(t *testing.T) {
	t.Setenv("METRICS_ADDR", "")
	if got := load(t).MetricsAddr; got != "" {
		t.Errorf("MetricsAddr with METRICS_ADDR empty = %q, want disabled", got)
	}
	t.Setenv("METRICS_ADDR", "127.0.0.1:9100")
	if got := load(t).MetricsAddr; got != "127.0.0.1:9100" {
		t.Errorf("MetricsAddr = %q, want the override", got)
	}
	if err := os.Unsetenv("METRICS_ADDR"); err != nil {
		t.Fatal(err)
	}
	if got := load(t).MetricsAddr; got != DefaultMetricsAddr {
		t.Errorf("MetricsAddr unset = %q, want %q", got, DefaultMetricsAddr)
	}
}

func TestLoadUpstreamAndDevConfig(t *testing.T) {
	t.Setenv("UPSTREAM_URL", "")
	t.Setenv("DEV_CONFIG_FILE", "")
	if c := load(t); c.UpstreamURL != "https://api.anthropic.com" || c.DevConfigFile != "" {
		t.Errorf("defaults = %+v", c)
	}
	t.Setenv("UPSTREAM_URL", "http://127.0.0.1:1")
	t.Setenv("DEV_CONFIG_FILE", "/etc/ccproxy/dev.json")
	if c := load(t); c.UpstreamURL != "http://127.0.0.1:1" || c.DevConfigFile != "/etc/ccproxy/dev.json" {
		t.Errorf("overrides = %+v", c)
	}
}

func TestLoadDrainTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, env string
		want      time.Duration
	}{
		{"default when empty", "", 10 * time.Minute},
		{"override", "90s", 90 * time.Second},
		{"hours", "1h", time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DRAIN_TIMEOUT", tc.env)
			if got := load(t).DrainTimeout; got != tc.want {
				t.Errorf("DrainTimeout = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLoadRejectsBadDrainTimeout(t *testing.T) {
	for _, v := range []string{"10", "soon", "0s", "-1m"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("DRAIN_TIMEOUT", v)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "DRAIN_TIMEOUT") {
				t.Errorf("Load() err = %v, want a DRAIN_TIMEOUT error", err)
			}
		})
	}
}

func TestLoadVault(t *testing.T) {
	for _, k := range []string{"VAULT_ADDR", "VAULT_K8S_ROLE", "VAULT_K8S_MOUNT", "VAULT_K8S_TOKEN_PATH", "VAULT_KV_MOUNT", "VAULT_SUBSCRIPTIONS_PATH", "VAULT_DB_CREDENTIALS_PATH", "VAULT_CACHE_TTL", "VAULT_REQUEST_TIMEOUT", "VAULT_ALLOW_INSECURE_HTTP"} {
		t.Setenv(k, "")
	}
	want := Vault{
		K8sRole:           "ccproxy",
		K8sMount:          "kubernetes",
		TokenPath:         "/var/run/secrets/kubernetes.io/serviceaccount/token",
		KVMount:           "kv",
		SubscriptionsPath: "service/ccproxy/subscriptions",
		CacheTTL:          5 * time.Minute,
		RequestTimeout:    10 * time.Second,
	}
	if got := load(t).Vault; got != want {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}

	for k, v := range map[string]string{
		"VAULT_ADDR": "https://vault.example.com:8200", "VAULT_K8S_ROLE": "proxy", "VAULT_K8S_MOUNT": "k8s/example",
		"VAULT_K8S_TOKEN_PATH": "/var/run/secrets/vault/token", "VAULT_KV_MOUNT": "secret",
		"VAULT_SUBSCRIPTIONS_PATH": "ccproxy/subs", "VAULT_DB_CREDENTIALS_PATH": "ccproxy/db", "VAULT_CACHE_TTL": "30s", "VAULT_REQUEST_TIMEOUT": "3s",
		"VAULT_ALLOW_INSECURE_HTTP": "true",
	} {
		t.Setenv(k, v)
	}
	want = Vault{
		Addr: "https://vault.example.com:8200", K8sRole: "proxy", K8sMount: "k8s/example",
		TokenPath: "/var/run/secrets/vault/token", KVMount: "secret",
		SubscriptionsPath: "ccproxy/subs", DBCredentialsPath: "ccproxy/db", CacheTTL: 30 * time.Second, RequestTimeout: 3 * time.Second,
		AllowInsecureHTTP: true,
	}
	if got := load(t).Vault; got != want {
		t.Errorf("overrides = %+v, want %+v", got, want)
	}
}

func TestLoadRejectsBadVaultCacheTTL(t *testing.T) {
	for _, v := range []string{"5", "0s", "-1m"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("VAULT_CACHE_TTL", v)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "VAULT_CACHE_TTL") {
				t.Errorf("Load() err = %v, want a VAULT_CACHE_TTL error", err)
			}
		})
	}
}

func TestLoadRejectsBadVaultRequestTimeout(t *testing.T) {
	for _, v := range []string{"10", "0s", "-1s"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("VAULT_REQUEST_TIMEOUT", v)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "VAULT_REQUEST_TIMEOUT") {
				t.Errorf("Load() err = %v, want a VAULT_REQUEST_TIMEOUT error", err)
			}
		})
	}
}

func TestLoadRejectsBadVaultInsecureFlag(t *testing.T) {
	t.Setenv("VAULT_ALLOW_INSECURE_HTTP", "maybe")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "VAULT_ALLOW_INSECURE_HTTP must be true or false") {
		t.Errorf("Load() err = %v", err)
	}
}

func clearDBEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"DB_HOST", "DB_PORT", "DB_NAME", "DB_SSLMODE", "VAULT_ADDR", "VAULT_DB_CREDENTIALS_PATH"} {
		t.Setenv(k, "")
	}
}

func TestLoadDBDisabledByDefault(t *testing.T) {
	clearDBEnv(t)
	got := load(t).DB
	want := DB{Port: 5432, SSLMode: "verify-full"}
	if got != want || got.Enabled() {
		t.Errorf("DB = %+v (enabled %v), want %+v disabled", got, got.Enabled(), want)
	}
}

func TestLoadDB(t *testing.T) {
	clearDBEnv(t)
	for k, v := range map[string]string{
		"DB_HOST": "db.example.com", "DB_PORT": "6432", "DB_NAME": "ccproxy", "DB_SSLMODE": "require",
		"VAULT_ADDR": "https://vault.example.com:8200", "VAULT_DB_CREDENTIALS_PATH": "ccproxy/db",
	} {
		t.Setenv(k, v)
	}
	got := load(t).DB
	want := DB{Host: "db.example.com", Port: 6432, Name: "ccproxy", SSLMode: "require"}
	if got != want || !got.Enabled() {
		t.Errorf("DB = %+v (enabled %v), want %+v enabled", got, got.Enabled(), want)
	}
}

func TestLoadRejectsBadDB(t *testing.T) {
	enabled := map[string]string{
		"DB_HOST": "db.example.com", "DB_NAME": "ccproxy",
		"VAULT_ADDR": "https://vault.example.com:8200", "VAULT_DB_CREDENTIALS_PATH": "ccproxy/db",
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"port not a number", map[string]string{"DB_PORT": "pg"}, "DB_PORT"},
		{"port zero", map[string]string{"DB_PORT": "0"}, "DB_PORT"},
		{"port too large", map[string]string{"DB_PORT": "65536"}, "DB_PORT"},
		{"unknown sslmode", map[string]string{"DB_SSLMODE": "on"}, "DB_SSLMODE"},
		{"sslmode checked while disabled", map[string]string{"DB_HOST": "", "DB_SSLMODE": "VERIFY-FULL"}, "DB_SSLMODE"},
		{"no name", map[string]string{"DB_NAME": ""}, "DB_NAME is required"},
		{"host with port", map[string]string{"DB_HOST": "db.example.com:5432"}, "DB_HOST"},
		{"host as url", map[string]string{"DB_HOST": "postgres://db.example.com"}, "DB_HOST"},
		{"host list", map[string]string{"DB_HOST": "db1.example.com,db2.example.com"}, "DB_HOST"},
		{"host with user", map[string]string{"DB_HOST": "user@db.example.com"}, "DB_HOST"},
		{"host with space", map[string]string{"DB_HOST": "db .example.com"}, "DB_HOST"},
		{"socket path", map[string]string{"DB_HOST": "/var/run/postgresql"}, "DB_HOST"},
		{"empty label", map[string]string{"DB_HOST": "db..example.com"}, "DB_HOST"},
		{"bracketed ipv6", map[string]string{"DB_HOST": "[2001:db8::1]"}, "DB_HOST"},
		{"no vault", map[string]string{"VAULT_ADDR": ""}, "VAULT_ADDR is not"},
		{"no credentials path", map[string]string{"VAULT_DB_CREDENTIALS_PATH": ""}, "VAULT_DB_CREDENTIALS_PATH is not"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearDBEnv(t)
			for k, v := range enabled {
				t.Setenv(k, v)
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load() err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestLoadAcceptsDBHosts(t *testing.T) {
	for _, host := range []string{"postgres-pooler", "postgres-pooler.ccproxy.svc", "db.example.com.", "192.0.2.10", "2001:db8::1", "pg_1.example.com"} {
		t.Run(host, func(t *testing.T) {
			clearDBEnv(t)
			for k, v := range map[string]string{
				"DB_HOST": host, "DB_NAME": "ccproxy",
				"VAULT_ADDR": "https://vault.example.com:8200", "VAULT_DB_CREDENTIALS_PATH": "ccproxy/db",
			} {
				t.Setenv(k, v)
			}
			if got := load(t).DB.Host; got != host {
				t.Errorf("DB.Host = %q, want %q", got, host)
			}
		})
	}
}

func TestLoadDBNeedsNothingElseWhenDisabled(t *testing.T) {
	clearDBEnv(t)
	t.Setenv("DB_NAME", "ccproxy")
	if c := load(t); c.DB.Enabled() {
		t.Errorf("DB enabled without DB_HOST: %+v", c.DB)
	}
}
