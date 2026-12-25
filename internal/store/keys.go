package store

import (
	"context"
	"regexp"
	"time"

	"github.com/IUCLabs/golib/pg"
)

// HashLen is the length of a key hash: a SHA-256 digest.
const HashLen = 32

// PurgeLockName names the advisory lock that lets one replica at a time purge.
const PurgeLockName = "ccproxy-purge"

// RevokedMaxKeysPerClient is the revoked_reason of keys displaced by a newer
// key under the role's per-client cap.
const RevokedMaxKeysPerClient = "max_keys_per_client"

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

var subjectRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// ValidateSubject checks a subject filter without echoing it in the error,
// since a caller may pass an email by mistake.
func ValidateSubject(subject string) error {
	if !subjectRE.MatchString(subject) {
		return invalidf("subject must match %s", subjectRE)
	}
	return nil
}

// Key is an issued key's record. The hash is write-only: no read returns it.
type Key struct {
	ID            string
	Role          string
	Subject       string
	ClientName    string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	RevokedAt     *time.Time
	RevokedReason string
	LastUsedAt    *time.Time
}

// Active reports whether the key is usable at now.
func (k Key) Active(now time.Time) bool {
	return k.RevokedAt == nil && now.Before(k.ExpiresAt)
}

// NewKey is a key to insert.
type NewKey struct {
	Hash       []byte
	Role       string
	Subject    string
	ClientName string
	ExpiresAt  time.Time
	// MaxActive, when positive, revokes the subject's oldest active keys under
	// the role so at most this many remain, the new one included.
	MaxActive int
}

// Validate checks the fields CreateKey writes.
func (n NewKey) Validate() error {
	if len(n.Hash) != HashLen {
		return invalidf("key hash must be %d bytes", HashLen)
	}
	if err := ValidateRoleName(n.Role); err != nil {
		return err
	}
	if n.Subject == "" {
		return invalidf("subject is empty")
	}
	if n.ExpiresAt.IsZero() {
		return invalidf("expires_at is unset")
	}
	if n.MaxActive < 0 {
		return invalidf("max_active must not be negative")
	}
	return nil
}

// KeyFilter selects keys. Empty fields match everything.
type KeyFilter struct {
	Role    string
	Subject string
	// Active, when set, keeps only active keys (true) or only revoked or
	// expired ones (false). RevokeKeys ignores it.
	Active *bool
	// Limit caps how many keys ListKeys returns; 0 means no cap. RevokeKeys
	// ignores it.
	Limit int
}

const keyColumns = `id::text, role, subject, client_name, issued_at, expires_at,
    revoked_at, COALESCE(revoked_reason, ''), last_used_at`

func scanKey(row interface{ Scan(...any) error }) (Key, error) {
	var k Key
	err := row.Scan(&k.ID, &k.Role, &k.Subject, &k.ClientName, &k.IssuedAt, &k.ExpiresAt,
		&k.RevokedAt, &k.RevokedReason, &k.LastUsedAt)
	return k, err
}

// CreateKey inserts a key and applies MaxActive in the same transaction. The
// role must exist.
func (s *Store) CreateKey(ctx context.Context, n NewKey) (Key, error) {
	if err := n.Validate(); err != nil {
		return Key{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Key{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialises concurrent issues for one subject so the cap cannot be overshot.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, n.Role, n.Subject); err != nil {
		return Key{}, err
	}
	k, err := scanKey(tx.QueryRow(ctx, `
INSERT INTO keys (hash, role, subject, client_name, expires_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING `+keyColumns,
		n.Hash, n.Role, n.Subject, n.ClientName, n.ExpiresAt))
	if err != nil {
		return Key{}, mapErr(err)
	}
	if n.MaxActive > 0 {
		// Locks the subject's active keys in id order, then revokes all but the
		// newest MaxActive among those still active once locked.
		_, err := tx.Exec(ctx, `
WITH locked AS MATERIALIZED (
    SELECT id, issued_at FROM keys
    WHERE role = $1 AND subject = $2 AND revoked_at IS NULL AND expires_at > now()
    ORDER BY id
    FOR UPDATE
), target AS (
    SELECT id FROM locked
    ORDER BY (id = $3::text::uuid) DESC, issued_at DESC, id DESC
    OFFSET $5
)
UPDATE keys k SET revoked_at = now(), revoked_reason = $4
FROM target
WHERE k.id = target.id`, n.Role, n.Subject, k.ID, RevokedMaxKeysPerClient, n.MaxActive)
		if err != nil {
			return Key{}, mapErr(err)
		}
	}
	return k, mapErr(tx.Commit(ctx))
}

// LookupKey returns the key with the given hash, whatever its state; callers
// check Active.
func (s *Store) LookupKey(ctx context.Context, hash []byte) (Key, error) {
	if len(hash) != HashLen {
		return Key{}, ErrNotFound
	}
	k, err := scanKey(s.pool.QueryRow(ctx, `SELECT `+keyColumns+` FROM keys WHERE hash = $1`, hash))
	return k, mapErr(err)
}

// GetKey returns one key by id.
func (s *Store) GetKey(ctx context.Context, id string) (Key, error) {
	if !uuidRE.MatchString(id) {
		return Key{}, ErrNotFound
	}
	k, err := scanKey(s.pool.QueryRow(ctx, `SELECT `+keyColumns+` FROM keys WHERE id = $1::text::uuid`, id))
	return k, mapErr(err)
}

// ListKeys returns the keys matching f, newest first.
func (s *Store) ListKeys(ctx context.Context, f KeyFilter) ([]Key, error) {
	if f.Limit < 0 {
		return nil, invalidf("limit must not be negative")
	}
	var limit *int
	if f.Limit > 0 {
		limit = &f.Limit
	}
	rows, err := s.pool.Query(ctx, `SELECT `+keyColumns+` FROM keys
WHERE ($1::text = '' OR role = $1)
  AND ($2::text = '' OR subject = $2)
  AND ($3::boolean IS NULL OR $3 = (revoked_at IS NULL AND expires_at > now()))
ORDER BY issued_at DESC, id DESC
LIMIT $4::int`, f.Role, f.Subject, f.Active, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []Key{}
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, mapErr(rows.Err())
}

// RevokeKey revokes one key and reports whether it was unrevoked before.
// Revoking an already revoked key keeps its original time and reason.
func (s *Store) RevokeKey(ctx context.Context, id, reason string) (Key, bool, error) {
	if !uuidRE.MatchString(id) {
		return Key{}, false, ErrNotFound
	}
	var k Key
	var changed bool
	err := s.pool.QueryRow(ctx, `
WITH old AS (
    SELECT id AS old_id, revoked_at IS NULL AS was_unrevoked
    FROM keys WHERE id = $1::text::uuid
    FOR UPDATE
)
UPDATE keys SET
    revoked_at = COALESCE(revoked_at, now()),
    revoked_reason = CASE WHEN revoked_at IS NULL THEN $2::text ELSE revoked_reason END
FROM old
WHERE id = old.old_id
RETURNING `+keyColumns+`, old.was_unrevoked`, id, reason).Scan(&k.ID, &k.Role, &k.Subject, &k.ClientName,
		&k.IssuedAt, &k.ExpiresAt, &k.RevokedAt, &k.RevokedReason, &k.LastUsedAt, &changed)
	return k, changed, mapErr(err)
}

// RevokeKeys revokes every unrevoked key matching f's role and subject and
// returns how many it revoked. At least one of them must be set; Active and
// Limit are ignored.
func (s *Store) RevokeKeys(ctx context.Context, f KeyFilter, reason string) (int64, error) {
	if f.Role == "" && f.Subject == "" {
		return 0, invalidf("bulk revoke needs a role or a subject")
	}
	tag, err := s.pool.Exec(ctx, `
WITH target AS MATERIALIZED (
    SELECT id FROM keys
    WHERE revoked_at IS NULL
      AND ($1::text = '' OR role = $1)
      AND ($2::text = '' OR subject = $2)
    ORDER BY id
    FOR UPDATE
)
UPDATE keys k SET revoked_at = now(), revoked_reason = $3
FROM target
WHERE k.id = target.id`, f.Role, f.Subject, reason)
	if err != nil {
		return 0, mapErr(err)
	}
	return tag.RowsAffected(), nil
}

// TouchKeys records last-use times by key id in one statement. A time older
// than the stored one is ignored, and unknown ids are skipped. It is best
// effort: rows another transaction holds locked are skipped, not waited on.
func (s *Store) TouchKeys(ctx context.Context, used map[string]time.Time) error {
	ids := make([]string, 0, len(used))
	times := make([]time.Time, 0, len(used))
	for id, t := range used {
		if uuidRE.MatchString(id) {
			ids = append(ids, id)
			times = append(times, t)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
WITH target AS MATERIALIZED (
    SELECT k.id, v.t FROM keys k
    JOIN unnest($1::text[], $2::timestamptz[]) AS v (id, t) ON k.id = v.id::uuid
    WHERE k.last_used_at IS NULL OR k.last_used_at < v.t
    ORDER BY k.id
    FOR UPDATE OF k SKIP LOCKED
)
UPDATE keys k SET last_used_at = target.t
FROM target
WHERE k.id = target.id AND (k.last_used_at IS NULL OR k.last_used_at < target.t)`, ids, times)
	return mapErr(err)
}

// PurgeKeys deletes keys that expired or were revoked before cutoff. Only one
// replica purges at a time; the others return ran=false at once.
func (s *Store) PurgeKeys(ctx context.Context, cutoff time.Time) (n int64, ran bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, pg.LockKey(PurgeLockName)).Scan(&ran); err != nil {
		return 0, false, err
	}
	if !ran {
		return 0, false, nil
	}
	// Locks in id order, as RevokeKeys does, so the two cannot deadlock.
	tag, err := tx.Exec(ctx, `
WITH target AS MATERIALIZED (
    SELECT id FROM keys
    WHERE expires_at < $1 OR revoked_at < $1
    ORDER BY id
    FOR UPDATE
)
DELETE FROM keys k
USING target
WHERE k.id = target.id`, cutoff)
	if err != nil {
		return 0, true, mapErr(err)
	}
	return tag.RowsAffected(), true, mapErr(tx.Commit(ctx))
}

// CountActiveKeys returns the number of active keys per role.
func (s *Store) CountActiveKeys(ctx context.Context) (map[string]int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT role, count(*) FROM keys
WHERE revoked_at IS NULL AND expires_at > now()
GROUP BY role`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var role string
		var n int64
		if err := rows.Scan(&role, &n); err != nil {
			return nil, mapErr(err)
		}
		out[role] = n
	}
	return out, mapErr(rows.Err())
}
