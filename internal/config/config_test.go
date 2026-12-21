package config

import "testing"

func TestLoadListenAddr(t *testing.T) {
	for _, tc := range []struct{ name, env, want string }{
		{"default when empty", "", ":8000"},
		{"override", "127.0.0.1:9000", "127.0.0.1:9000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LISTEN_ADDR", tc.env)
			if got := Load().ListenAddr; got != tc.want {
				t.Errorf("ListenAddr = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoadUpstreamAndDevConfig(t *testing.T) {
	t.Setenv("UPSTREAM_URL", "")
	t.Setenv("DEV_CONFIG_FILE", "")
	if c := Load(); c.UpstreamURL != "https://api.anthropic.com" || c.DevConfigFile != "" {
		t.Errorf("defaults = %+v", c)
	}
	t.Setenv("UPSTREAM_URL", "http://127.0.0.1:1")
	t.Setenv("DEV_CONFIG_FILE", "/etc/ccproxy/dev.json")
	if c := Load(); c.UpstreamURL != "http://127.0.0.1:1" || c.DevConfigFile != "/etc/ccproxy/dev.json" {
		t.Errorf("overrides = %+v", c)
	}
}
