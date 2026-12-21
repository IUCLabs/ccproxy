// Package config loads ccproxy server configuration from the environment.
package config

import "os"

// Config is the resolved server configuration.
type Config struct {
	ListenAddr string
}

// Load reads configuration from the environment, applying defaults.
func Load() Config {
	return Config{ListenAddr: getenv("LISTEN_ADDR", ":8000")}
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
