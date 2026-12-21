// Package config loads ccproxy server configuration from the environment.
package config

import "os"

// Config is the resolved server configuration.
type Config struct {
	ListenAddr    string
	UpstreamURL   string
	DevConfigFile string
}

// Load reads configuration from the environment, applying defaults.
func Load() Config {
	return Config{
		ListenAddr:    getenv("LISTEN_ADDR", ":8000"),
		UpstreamURL:   getenv("UPSTREAM_URL", "https://api.anthropic.com"),
		DevConfigFile: os.Getenv("DEV_CONFIG_FILE"),
	}
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
