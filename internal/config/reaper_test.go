package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadReaper(t *testing.T) {
	for _, tc := range []struct {
		name, retention, interval string
		want                      Reaper
	}{
		{"defaults", "", "", Reaper{Retention: 720 * time.Hour, Interval: time.Hour}},
		{"overrides", "168h", "15m", Reaper{Retention: 168 * time.Hour, Interval: 15 * time.Minute}},
		{"minimum interval", "1h", "1m", Reaper{Retention: time.Hour, Interval: time.Minute}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEY_RETENTION", tc.retention)
			t.Setenv("KEY_REAPER_INTERVAL", tc.interval)
			if got := load(t).Reaper; got != tc.want {
				t.Errorf("Reaper = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestLoadRejectsBadReaper(t *testing.T) {
	for _, tc := range []struct{ name, retention, interval, want string }{
		{"retention not a duration", "30d", "", "KEY_RETENTION"},
		{"retention zero", "0s", "", "KEY_RETENTION"},
		{"retention negative", "-1h", "", "KEY_RETENTION"},
		{"interval not a duration", "", "hourly", "KEY_REAPER_INTERVAL"},
		{"interval below a minute", "", "30s", "KEY_REAPER_INTERVAL"},
		{"interval negative", "", "-1h", "KEY_REAPER_INTERVAL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEY_RETENTION", tc.retention)
			t.Setenv("KEY_REAPER_INTERVAL", tc.interval)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load() error = %v, want one naming %s", err, tc.want)
			}
		})
	}
}
