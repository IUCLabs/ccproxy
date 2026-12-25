package store

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"time"
)

// Role grants callers matching its bindings keys that use its subscriptions.
type Role struct {
	Name string
	// Subscriptions lists subscription aliases; requests are spread across the enabled ones.
	Subscriptions []string
	// TTL is the default key lifetime and MaxTTL the ceiling a caller may ask
	// for; both are whole seconds.
	TTL    time.Duration
	MaxTTL time.Duration
	// MaxKeysPerClient caps active keys per subject; 0 means no cap.
	MaxKeysPerClient     int
	BoundServiceAccounts []string
	BoundGroups          []string
	BoundEntities        []string
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

// LogValue logs the subscription count rather than the aliases.
func (r Role) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", r.Name),
		slog.Int("subscriptions", len(r.Subscriptions)),
		slog.Duration("ttl", r.TTL),
		slog.Duration("max_ttl", r.MaxTTL),
	)
}

// ValidateRoleName checks a role name, which is used as a metric label.
func ValidateRoleName(name string) error {
	if !identifierRE.MatchString(name) {
		return invalidf("role name %q must match %s", name, identifierRE)
	}
	return nil
}

// Validate checks the fields PutRole writes.
func (r Role) Validate() error {
	if err := ValidateRoleName(r.Name); err != nil {
		return err
	}
	if r.TTL < time.Second || r.TTL%time.Second != 0 {
		return invalidf("ttl_seconds must be a positive whole number of seconds")
	}
	if r.MaxTTL < r.TTL || r.MaxTTL%time.Second != 0 {
		return invalidf("max_ttl_seconds must be whole seconds and at least ttl_seconds")
	}
	if r.MaxKeysPerClient < 0 || r.MaxKeysPerClient > math.MaxInt32 {
		return invalidf("max_keys_per_client must be between 0 and %d", math.MaxInt32)
	}
	seen := map[string]bool{}
	for _, alias := range r.Subscriptions {
		if err := ValidateAlias(alias); err != nil {
			return err
		}
		if seen[alias] {
			return invalidf("subscriptions has a duplicate entry")
		}
		seen[alias] = true
	}
	for field, list := range map[string][]string{
		"bound_service_accounts": r.BoundServiceAccounts,
		"bound_groups":           r.BoundGroups,
		"bound_entities":         r.BoundEntities,
	} {
		for _, v := range list {
			if v == "" {
				return invalidf("%s has an empty entry", field)
			}
		}
	}
	return nil
}

const roleColumns = `name, subscriptions, ttl_seconds, max_ttl_seconds, max_keys_per_client,
    bound_service_accounts, bound_groups, bound_entities, created_at, updated_at`

func scanRole(row interface{ Scan(...any) error }) (Role, error) {
	var r Role
	var ttl, maxTTL int64
	err := row.Scan(&r.Name, &r.Subscriptions, &ttl, &maxTTL, &r.MaxKeysPerClient,
		&r.BoundServiceAccounts, &r.BoundGroups, &r.BoundEntities, &r.CreatedAt, &r.UpdatedAt)
	r.TTL = time.Duration(ttl) * time.Second
	r.MaxTTL = time.Duration(maxTTL) * time.Second
	return r, err
}

// PutRole creates or replaces a role by name and returns the stored row. Every
// subscription alias it lists must exist.
func (s *Store) PutRole(ctx context.Context, r Role) (Role, error) {
	if err := r.Validate(); err != nil {
		return Role{}, err
	}
	subs := nonNil(r.Subscriptions)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Role{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// KEY SHARE holds off a concurrent DeleteSubscription until this commits.
	rows, err := tx.Query(ctx, `SELECT alias FROM subscriptions WHERE alias = ANY ($1) FOR KEY SHARE`, subs)
	if err != nil {
		return Role{}, mapErr(err)
	}
	found := 0
	for rows.Next() {
		found++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Role{}, mapErr(err)
	}
	if missing := len(subs) - found; missing > 0 {
		return Role{}, fmt.Errorf("%w: role lists %d unknown subscription(s)", ErrInvalid, missing)
	}

	got, err := scanRole(tx.QueryRow(ctx, `
INSERT INTO roles (name, subscriptions, ttl_seconds, max_ttl_seconds, max_keys_per_client,
    bound_service_accounts, bound_groups, bound_entities)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (name) DO UPDATE SET
    subscriptions = EXCLUDED.subscriptions,
    ttl_seconds = EXCLUDED.ttl_seconds,
    max_ttl_seconds = EXCLUDED.max_ttl_seconds,
    max_keys_per_client = EXCLUDED.max_keys_per_client,
    bound_service_accounts = EXCLUDED.bound_service_accounts,
    bound_groups = EXCLUDED.bound_groups,
    bound_entities = EXCLUDED.bound_entities,
    updated_at = now()
RETURNING `+roleColumns,
		r.Name, subs, int64(r.TTL/time.Second), int64(r.MaxTTL/time.Second), r.MaxKeysPerClient,
		nonNil(r.BoundServiceAccounts), nonNil(r.BoundGroups), nonNil(r.BoundEntities)))
	if err != nil {
		return Role{}, mapErr(err)
	}
	return got, mapErr(tx.Commit(ctx))
}

// GetRole returns one role by name.
func (s *Store) GetRole(ctx context.Context, name string) (Role, error) {
	got, err := scanRole(s.pool.QueryRow(ctx, `SELECT `+roleColumns+` FROM roles WHERE name = $1`, name))
	return got, mapErr(err)
}

// ListRoles returns every role ordered by name.
func (s *Store) ListRoles(ctx context.Context) ([]Role, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+roleColumns+` FROM roles ORDER BY name`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []Role{}
	for rows.Next() {
		r, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, mapErr(rows.Err())
}

// DeleteRole removes a role together with every key issued under it. The
// role row is locked first, which holds off new keys for it, then its keys in
// id order, as RevokeKeys locks them, before the cascading delete.
func (s *Store) DeleteRole(ctx context.Context, name string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var found string
	if err := tx.QueryRow(ctx, `SELECT name FROM roles WHERE name = $1 FOR UPDATE`, name).Scan(&found); err != nil {
		return mapErr(err)
	}
	if _, err := tx.Exec(ctx, `
SELECT count(*) FROM (
    SELECT id FROM keys WHERE role = $1 ORDER BY id FOR UPDATE
) locked`, name); err != nil {
		return mapErr(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM roles WHERE name = $1`, name); err != nil {
		return mapErr(err)
	}
	return mapErr(tx.Commit(ctx))
}
