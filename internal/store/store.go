// Package store is ccproxy's Postgres persistence for subscriptions, roles and
// issued keys. Subscription names may be email addresses, so they never appear
// in errors or log values; the alias does.
package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/IUCLabs/golib/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/IUCLabs/ccproxy/migrations"
)

var (
	// ErrNotFound reports that the requested row does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict reports a uniqueness violation, such as a taken alias.
	ErrConflict = errors.New("conflict")
	// ErrInUse reports that a row is still referenced, such as a subscription
	// named by a role.
	ErrInUse = errors.New("in use")
	// ErrInvalid reports input that fails validation.
	ErrInvalid = errors.New("invalid")
)

// identifierRE matches aliases and role names: both are metric label values.
var identifierRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Store is the Postgres-backed repository. It is safe for concurrent use.
type Store struct {
	pool *pgxpool.Pool
}

// Options tune Open. A zero timeout leaves that phase bounded only by ctx.
type Options struct {
	Logger *slog.Logger
	// ConnectTimeout bounds connecting and the first ping.
	ConnectTimeout time.Duration
	// MigrateTimeout bounds migrations, including the wait for another
	// replica's migration lock.
	MigrateTimeout time.Duration
}

// Open connects to dsn and applies the embedded migrations under an advisory
// lock before returning.
func Open(ctx context.Context, dsn string, opts Options) (*Store, error) {
	cctx, cancel := withTimeout(ctx, opts.ConnectTimeout)
	pool, err := pg.New(cctx, dsn, opts.Logger)
	cancel()
	if err != nil {
		return nil, err
	}
	mctx, cancel := withTimeout(ctx, opts.MigrateTimeout)
	defer cancel()
	if err := pg.Migrate(mctx, pool, migrations.FS, pg.MigrateOptions{
		LockName: migrations.LockName,
		Logger:   opts.Logger,
	}); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}

// Ping reports whether the database is reachable, for readiness checks.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Close releases the pool.
func (s *Store) Close() { s.pool.Close() }

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// mapErr turns driver errors into the package's sentinel errors. The driver's
// message is dropped for constraint errors because it can quote row values.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return fmt.Errorf("%w: %s", ErrConflict, pgErr.ConstraintName)
		case "23503":
			return fmt.Errorf("%w: %s", ErrNotFound, pgErr.ConstraintName)
		case "23514", "22P02", "22001":
			return fmt.Errorf("%w: %s", ErrInvalid, pgErr.ConstraintName)
		case "22021", "22P05":
			return fmt.Errorf("%w: invalid character encoding", ErrInvalid)
		}
	}
	return err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
