// Package config loads ccproxy server configuration from the environment.
package config

import (
	"fmt"
	"os"
	"time"
)

// DefaultDrainTimeout matches Claude Code's default per-request budget
// (API_TIMEOUT_MS, 10 minutes), so a response in flight at shutdown can finish.
const DefaultDrainTimeout = 10 * time.Minute

// Config is the resolved server configuration.
type Config struct {
	ListenAddr    string
	UpstreamURL   string
	DevConfigFile string
	// DrainTimeout bounds how long shutdown waits for requests in flight.
	DrainTimeout time.Duration
}

// Load reads configuration from the environment, applying defaults.
func Load() (Config, error) {
	c := Config{
		ListenAddr:    getenv("LISTEN_ADDR", ":8000"),
		UpstreamURL:   getenv("UPSTREAM_URL", "https://api.anthropic.com"),
		DevConfigFile: os.Getenv("DEV_CONFIG_FILE"),
		DrainTimeout:  DefaultDrainTimeout,
	}
	if v := os.Getenv("DRAIN_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("DRAIN_TIMEOUT %q: want a positive duration such as 10m", v)
		}
		c.DrainTimeout = d
	}
	return c, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
