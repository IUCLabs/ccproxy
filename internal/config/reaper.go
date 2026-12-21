package config

import (
	"fmt"
	"os"
	"time"
)

// Key reaper defaults. Retention keeps dead keys long enough to audit who held
// one after it stopped working.
const (
	DefaultKeyRetention      = 30 * 24 * time.Hour
	DefaultKeyReaperInterval = time.Hour
)

// Reaper configures the background purge of expired and revoked keys.
type Reaper struct {
	// Retention is how long a key is kept after it expired or was revoked.
	Retention time.Duration
	// Interval is the time between purge runs.
	Interval time.Duration
}

func (c *Config) loadReaper() error {
	c.Reaper = Reaper{Retention: DefaultKeyRetention, Interval: DefaultKeyReaperInterval}
	if v := os.Getenv("KEY_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return fmt.Errorf("KEY_RETENTION %q: want a positive duration such as 720h", v)
		}
		c.Reaper.Retention = d
	}
	if v := os.Getenv("KEY_REAPER_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute {
			return fmt.Errorf("KEY_REAPER_INTERVAL %q: want a duration of at least 1m, such as 1h", v)
		}
		c.Reaper.Interval = d
	}
	return nil
}
