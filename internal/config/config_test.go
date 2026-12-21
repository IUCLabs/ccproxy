package config

import (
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
