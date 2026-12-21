CREATE TABLE IF NOT EXISTS subscriptions (
    name             TEXT PRIMARY KEY CHECK (name <> ''),
    alias            TEXT NOT NULL UNIQUE CHECK (alias ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    enabled          BOOLEAN NOT NULL DEFAULT true,
    token_expires_at TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS roles (
    name                   TEXT PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    subscriptions          TEXT[] NOT NULL DEFAULT '{}',
    ttl_seconds            BIGINT NOT NULL CHECK (ttl_seconds > 0),
    max_ttl_seconds        BIGINT NOT NULL,
    max_keys_per_client    INTEGER NOT NULL DEFAULT 0 CHECK (max_keys_per_client >= 0),
    bound_service_accounts TEXT[] NOT NULL DEFAULT '{}',
    bound_groups           TEXT[] NOT NULL DEFAULT '{}',
    bound_entities         TEXT[] NOT NULL DEFAULT '{}',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (max_ttl_seconds >= ttl_seconds)
);

CREATE TABLE IF NOT EXISTS keys (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hash           BYTEA NOT NULL UNIQUE CHECK (octet_length(hash) = 32),
    role           TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
    subject        TEXT NOT NULL CHECK (subject <> ''),
    client_name    TEXT NOT NULL DEFAULT '',
    issued_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ,
    revoked_reason TEXT,
    last_used_at   TIMESTAMPTZ,
    CHECK (expires_at > issued_at)
);

CREATE INDEX IF NOT EXISTS keys_role_subject_issued_idx ON keys (role, subject, issued_at);
CREATE INDEX IF NOT EXISTS keys_subject_idx ON keys (subject);
CREATE INDEX IF NOT EXISTS keys_expires_at_idx ON keys (expires_at);
