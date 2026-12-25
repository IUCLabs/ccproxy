package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadFailover(t *testing.T) {
	for _, tc := range []struct {
		name, cooldown, max, body string
		want                      Failover
	}{
		{"defaults", "", "", "", Failover{Cooldown: time.Minute, MaxCooldown: time.Hour, MaxBodyBytes: 16 << 20}},
		{"overrides", "30s", "5h", "1048576", Failover{Cooldown: 30 * time.Second, MaxCooldown: 5 * time.Hour, MaxBodyBytes: 1 << 20}},
		{"retry off", "", "", "0", Failover{Cooldown: time.Minute, MaxCooldown: time.Hour}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SUBSCRIPTION_COOLDOWN", tc.cooldown)
			t.Setenv("SUBSCRIPTION_COOLDOWN_MAX", tc.max)
			t.Setenv("FAILOVER_MAX_BODY_BYTES", tc.body)
			if got := load(t).Failover; got != tc.want {
				t.Errorf("Failover = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestLoadRejectsBadFailover(t *testing.T) {
	for _, tc := range []struct{ name, cooldown, max, body, want string }{
		{"cooldown not a duration", "soon", "", "", "SUBSCRIPTION_COOLDOWN"},
		{"cooldown below a second", "500ms", "", "", "SUBSCRIPTION_COOLDOWN"},
		{"max not a duration", "", "1d", "", "SUBSCRIPTION_COOLDOWN_MAX"},
		{"cooldown over max", "2h", "1h", "", "SUBSCRIPTION_COOLDOWN_MAX"},
		{"body not a number", "", "", "16MiB", "FAILOVER_MAX_BODY_BYTES"},
		{"body negative", "", "", "-1", "FAILOVER_MAX_BODY_BYTES"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SUBSCRIPTION_COOLDOWN", tc.cooldown)
			t.Setenv("SUBSCRIPTION_COOLDOWN_MAX", tc.max)
			t.Setenv("FAILOVER_MAX_BODY_BYTES", tc.body)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load() error = %v, want one naming %s", err, tc.want)
			}
		})
	}
}
