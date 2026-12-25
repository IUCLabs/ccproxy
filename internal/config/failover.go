package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// Failover defaults.
const (
	DefaultSubscriptionCooldown    = time.Minute
	DefaultSubscriptionCooldownMax = time.Hour
	DefaultFailoverMaxBodyBytes    = 16 << 20
	DefaultFailoverBodyBudgetBytes = 64 << 20
	// MaxFailoverMaxBodyBytes is the most FAILOVER_MAX_BODY_BYTES may be.
	MaxFailoverMaxBodyBytes = 1 << 30
)

// Failover configures how requests move between a role's subscriptions.
type Failover struct {
	// Cooldown is how long a subscription is skipped after a 401, or a
	// rate-limit 429 without a usable reset time.
	Cooldown time.Duration
	// MaxCooldown caps any cooldown, including one from a reset header.
	MaxCooldown time.Duration
	// MaxBodyBytes is the largest request body kept so the request can be
	// retried on another subscription.
	MaxBodyBytes int64
	// BodyBudgetBytes caps the bytes buffered for retries across all requests.
	BodyBudgetBytes int64
}

func (c *Config) loadFailover() error {
	c.Failover = Failover{
		Cooldown:        DefaultSubscriptionCooldown,
		MaxCooldown:     DefaultSubscriptionCooldownMax,
		MaxBodyBytes:    DefaultFailoverMaxBodyBytes,
		BodyBudgetBytes: DefaultFailoverBodyBudgetBytes,
	}
	if v := os.Getenv("SUBSCRIPTION_COOLDOWN"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second {
			return fmt.Errorf("SUBSCRIPTION_COOLDOWN %q: want a duration of at least 1s, such as 1m", v)
		}
		c.Failover.Cooldown = d
	}
	if v := os.Getenv("SUBSCRIPTION_COOLDOWN_MAX"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second {
			return fmt.Errorf("SUBSCRIPTION_COOLDOWN_MAX %q: want a duration of at least 1s, such as 1h", v)
		}
		c.Failover.MaxCooldown = d
	}
	if c.Failover.Cooldown > c.Failover.MaxCooldown {
		return fmt.Errorf("SUBSCRIPTION_COOLDOWN %s is longer than SUBSCRIPTION_COOLDOWN_MAX %s", c.Failover.Cooldown, c.Failover.MaxCooldown)
	}
	if v := os.Getenv("FAILOVER_MAX_BODY_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > MaxFailoverMaxBodyBytes {
			return fmt.Errorf("FAILOVER_MAX_BODY_BYTES %q: want a byte count from 0 to %d", v, MaxFailoverMaxBodyBytes)
		}
		c.Failover.MaxBodyBytes = n
	}
	if v := os.Getenv("FAILOVER_BODY_BUDGET_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			return fmt.Errorf("FAILOVER_BODY_BUDGET_BYTES %q: want a byte count of 1 or more", v)
		}
		c.Failover.BodyBudgetBytes = n
	}
	if c.Failover.BodyBudgetBytes < c.Failover.MaxBodyBytes {
		return fmt.Errorf("FAILOVER_BODY_BUDGET_BYTES %d is less than FAILOVER_MAX_BODY_BYTES %d", c.Failover.BodyBudgetBytes, c.Failover.MaxBodyBytes)
	}
	return nil
}
