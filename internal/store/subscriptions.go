package store

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxNameLen bounds subscription names, which are used as Vault KV path
// segments.
const maxNameLen = 255

// Subscription is the metadata of one upstream subscription, identified by
// its Alias. Its OAuth token lives in Vault under Name, never here.
type Subscription struct {
	Name           string
	Alias          string
	Enabled        bool
	TokenExpiresAt *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// LogValue omits Name so a subscription can be logged without exposing it.
func (s Subscription) LogValue() slog.Value {
	return slog.GroupValue(slog.String("alias", s.Alias), slog.Bool("enabled", s.Enabled))
}

// ValidateSubscriptionName checks a name without echoing it in the error.
func ValidateSubscriptionName(name string) error {
	if !utf8.ValidString(name) {
		return invalidf("subscription name is not valid UTF-8")
	}
	if name == "" {
		return invalidf("subscription name is empty")
	}
	if len(name) > maxNameLen {
		return invalidf("subscription name is longer than %d bytes", maxNameLen)
	}
	if strings.TrimSpace(name) != name {
		return invalidf("subscription name has leading or trailing space")
	}
	if name == "." || name == ".." {
		return invalidf("subscription name must not be '.' or '..'")
	}
	if strings.Contains(name, "/") {
		return invalidf("subscription name contains '/'")
	}
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return invalidf("subscription name contains a control character")
	}
	return nil
}

// ValidateAlias checks a subscription alias without echoing it in the error,
// since a caller may pass a name by mistake.
func ValidateAlias(alias string) error {
	if !identifierRE.MatchString(alias) {
		return invalidf("alias must match %s", identifierRE)
	}
	return nil
}

// Validate checks the fields PutSubscription writes.
func (s Subscription) Validate() error {
	if err := ValidateSubscriptionName(s.Name); err != nil {
		return err
	}
	return ValidateAlias(s.Alias)
}

const subscriptionColumns = `name, alias, enabled, token_expires_at, created_at, updated_at`

func scanSubscription(row interface{ Scan(...any) error }) (Subscription, error) {
	var s Subscription
	err := row.Scan(&s.Name, &s.Alias, &s.Enabled, &s.TokenExpiresAt, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

// PutSubscription creates or replaces a subscription's metadata by alias and
// returns the stored row. A name held by another alias is ErrConflict.
func (s *Store) PutSubscription(ctx context.Context, sub Subscription) (Subscription, error) {
	if err := sub.Validate(); err != nil {
		return Subscription{}, err
	}
	row := s.pool.QueryRow(ctx, `
INSERT INTO subscriptions (name, alias, enabled, token_expires_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (alias) DO UPDATE SET
    name = EXCLUDED.name,
    enabled = EXCLUDED.enabled,
    token_expires_at = EXCLUDED.token_expires_at,
    updated_at = now()
RETURNING `+subscriptionColumns,
		sub.Name, sub.Alias, sub.Enabled, sub.TokenExpiresAt)
	got, err := scanSubscription(row)
	return got, mapErr(err)
}

// GetSubscription returns one subscription by alias.
func (s *Store) GetSubscription(ctx context.Context, alias string) (Subscription, error) {
	got, err := scanSubscription(s.pool.QueryRow(ctx,
		`SELECT `+subscriptionColumns+` FROM subscriptions WHERE alias = $1`, alias))
	return got, mapErr(err)
}

// ListSubscriptions returns every subscription ordered by alias.
func (s *Store) ListSubscriptions(ctx context.Context) ([]Subscription, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+subscriptionColumns+` FROM subscriptions ORDER BY alias`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []Subscription{}
	for rows.Next() {
		sub, err := scanSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, mapErr(rows.Err())
}

// DeleteSubscription removes a subscription by alias. It fails with ErrInUse
// while any role still lists it.
func (s *Store) DeleteSubscription(ctx context.Context, alias string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The row lock makes a concurrent PutRole naming this subscription wait,
	// then see it gone.
	var locked string
	if err := tx.QueryRow(ctx, `SELECT alias FROM subscriptions WHERE alias = $1 FOR UPDATE`, alias).Scan(&locked); err != nil {
		return mapErr(err)
	}
	var roles int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM roles WHERE $1 = ANY (subscriptions)`, alias).Scan(&roles); err != nil {
		return err
	}
	if roles > 0 {
		return fmt.Errorf("%w: subscription is listed by %d role(s)", ErrInUse, roles)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM subscriptions WHERE alias = $1`, alias); err != nil {
		return mapErr(err)
	}
	return tx.Commit(ctx)
}
