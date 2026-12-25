# Admin API

The admin API manages subscriptions, roles and issued keys. It is served under
`/ccproxy/v1/` only when `OIDC_ISSUER_URL` is set (which also needs `DB_HOST`);
otherwise every `/ccproxy/v1/` path is a 404. `POST /ccproxy/v1/keys` is the
key exchange, not part of this API; see the
[README](../README.md#key-exchange).

The `adminapi` package holds the wire types and a Go client;
`ccproxy admin` is a CLI over it.

## Authentication

Every request needs `Authorization: Bearer <token>`, a Vault identity token
signed by `OIDC_ISSUER_URL` whose `aud` includes `OIDC_ADMIN_AUDIENCE`.

| Variable | Default | Notes |
|---|---|---|
| `OIDC_ISSUER_URL` | unset | Enables the admin API and key exchange |
| `OIDC_ADMIN_AUDIENCE` | `ccproxy-admin` | `aud` an admin token must carry |
| `OIDC_AUDIENCE` | `ccproxy` | `aud` of key exchange tokens; with `OIDC_ISSUER_URL` set, startup fails if it equals `OIDC_ADMIN_AUDIENCE` |

Any valid token with the admin audience has full access: restrict who can
read the Vault OIDC role that mints it. The role is provisioned by the
operator; its path below is a placeholder.

```bash
export CCPROXY_TOKEN=$(vault read -field=token identity/oidc/token/<admin-oidc-role>)
curl -H "Authorization: Bearer $CCPROXY_TOKEN" https://ccproxy.example.com/ccproxy/v1/roles
```

The token is checked before routing and before the body is read, so any
`/ccproxy/v1/` path, known or not, except the `POST /ccproxy/v1/keys` key
exchange, answers:

| Status | `error.type` | When |
|---|---|---|
| 401 | `authentication_error` | No bearer token, or the token is invalid, expired, or has the wrong `aud` |
| 503 | `api_error` | The issuer's keys cannot be fetched to check the token |

Each change is logged as `admin action` with the caller's identity.

## Conventions

- Request and response bodies are JSON. Successful JSON responses carry
  `Cache-Control: no-store`.
- Times are RFC 3339 strings. Durations are integer `*_seconds` fields.
  Arrays are never `null`; unset optional times are `null`.
- Request bodies: at most 64 KiB (413 beyond), exactly one JSON object,
  unknown fields rejected with 400. Error messages name a field, never a
  value.
- Each request's database calls are bounded by 5 seconds.
- `PUT` creates or fully replaces: an omitted field takes its default, it does
  not keep the stored value.

### Errors

Every error has the shape of the Anthropic API's:

```json
{"type": "error", "error": {"type": "invalid_request_error", "message": "name is required"}}
```

| Status | `error.type` | Meaning |
|---|---|---|
| 400 | `invalid_request_error` | Bad path segment, query, body or field value |
| 401 | `authentication_error` | See [Authentication](#authentication) |
| 404 | `not_found_error` | The subscription, role or key does not exist |
| 404 | `route_not_found_error` | No such admin route |
| 405 | `invalid_request_error` | Method not allowed; `Allow` lists the allowed ones, except that `/ccproxy/v1/keys` sends `Allow: GET` although it also serves the `POST` key exchange |
| 409 | `conflict_error` | Still in use, or conflicts with an existing row |
| 413 | `invalid_request_error` | Body over 64 KiB |
| 503 | `api_error` | Identity check or database unavailable |

## Endpoints

| Method | Path | Success |
|---|---|---|
| `GET` | `/ccproxy/v1/subscriptions` | 200 `SubscriptionList` |
| `GET` | `/ccproxy/v1/subscriptions/{alias}` | 200 `Subscription` |
| `PUT` | `/ccproxy/v1/subscriptions/{alias}` | 200 `Subscription` |
| `DELETE` | `/ccproxy/v1/subscriptions/{alias}` | 204 |
| `GET` | `/ccproxy/v1/roles` | 200 `RoleList` |
| `GET` | `/ccproxy/v1/roles/{name}` | 200 `Role` |
| `PUT` | `/ccproxy/v1/roles/{name}` | 200 `Role` |
| `DELETE` | `/ccproxy/v1/roles/{name}` | 204 |
| `GET` | `/ccproxy/v1/keys` | 200 `KeyList` |
| `DELETE` | `/ccproxy/v1/keys/{id}` | 200 `Key` |
| `POST` | `/ccproxy/v1/keys/revoke` | 200 `RevokeKeysResponse` |

Aliases and role names: 1-63 characters of `a-z`, `0-9`, `_` or `-`, starting
with a letter or digit. Anything else in the path is a 400.

## Subscriptions

A subscription is addressed by its `alias`, which is immutable and is what
roles list. Its `name` is mutable and is the Vault KV key of its setup-token:
`<VAULT_KV_MOUNT>/data/<VAULT_SUBSCRIPTIONS_PATH>/<name>`, field
`oauth_token`.

### Subscription

| Field | Type | Notes |
|---|---|---|
| `alias` | string | Immutable |
| `name` | string | Vault KV key; may be an email |
| `enabled` | bool | A disabled subscription is never picked for a request; existing keys follow a change within the [propagation delay](#propagation-delay) |
| `token_expires_at` | time or `null` | When the setup-token expires; informational |
| `created_at`, `updated_at` | time | |

`GET /ccproxy/v1/subscriptions` returns `{"subscriptions": [Subscription, ...]}`,
ordered by alias.

### PUT /ccproxy/v1/subscriptions/{alias}

| Field | Type | Required | Notes |
|---|---|---|---|
| `alias` | string | no | If set, must equal the path |
| `name` | string | yes | Up to 255 bytes of UTF-8; no `/`, control characters, or leading or trailing space; not `.` or `..` |
| `enabled` | bool | no | Omitted means `true`, even when the stored row is disabled |
| `token_expires_at` | time | no | Omitted clears it |

```json
{"name": "user@example.com", "enabled": true, "token_expires_at": "2027-01-31T00:00:00Z"}
```

409 when another alias already has `name`.

**Renaming.** Changing `name` points the subscription at a different Vault
path. Each replica caches a key's resolved subscription name for 30 seconds,
or up to 5 minutes 30 seconds while the database cannot answer (see
[Propagation delay](#propagation-delay)), so keys keep reading the old path for
that long. Copy its `oauth_token` to the new path before the rename, and wait
out that window before deleting the old secret. The `PUT` is a full replace:
resend `enabled` and `token_expires_at`, or a disabled subscription is
re-enabled and its expiry cleared. The paths below assume the default
`VAULT_KV_MOUNT` (`kv`) and `VAULT_SUBSCRIPTIONS_PATH`
(`service/ccproxy/subscriptions`).

```bash
vault kv put kv/service/ccproxy/subscriptions/new@example.com oauth_token=<setup-token>
ccproxy admin subscription put team-a -f sub.json
# sub.json: {"name": "new@example.com", "enabled": true, "token_expires_at": "2027-01-31T00:00:00Z"}
# wait at least 30 seconds, longer if the database was unavailable
vault kv delete kv/service/ccproxy/subscriptions/old@example.com
```

### DELETE /ccproxy/v1/subscriptions/{alias}

204, or 409 while any role lists the alias. The Vault secret is not touched.

## Roles

### Role

| Field | Type | Notes |
|---|---|---|
| `name` | string | |
| `subscriptions` | string[] | Aliases; requests are spread across the enabled ones, see the [README](../README.md#subscription-selection-and-failover) |
| `ttl_seconds` | integer | Default key lifetime |
| `max_ttl_seconds` | integer | Longest lifetime a caller may ask for |
| `max_keys_per_client` | integer | Active keys kept per subject; `0` is no cap |
| `bound_service_accounts` | string[] | `<namespace>/<serviceaccount>` |
| `bound_groups` | string[] | Vault group names |
| `bound_entities` | string[] | Vault entity IDs (`sub`) |
| `created_at`, `updated_at` | time | |

A role with no bindings admits nobody. `GET /ccproxy/v1/roles` returns
`{"roles": [Role, ...]}`, ordered by name.

### PUT /ccproxy/v1/roles/{name}

| Field | Type | Required | Notes |
|---|---|---|---|
| `name` | string | no | If set, must equal the path |
| `ttl_seconds` | integer | yes | At least 1 |
| `max_ttl_seconds` | integer | yes | At least `ttl_seconds` |
| `subscriptions` | string[] | no | Each alias must exist; no duplicates. Existing keys follow a change within the [propagation delay](#propagation-delay) |
| `max_keys_per_client` | integer | no | 0 to 2147483647; omitted is 0 |
| `bound_service_accounts`, `bound_groups`, `bound_entities` | string[] | no | No empty entries; omitted is empty |

```json
{
  "subscriptions": ["team-a"],
  "ttl_seconds": 86400,
  "max_ttl_seconds": 2592000,
  "max_keys_per_client": 5,
  "bound_groups": ["admins"]
}
```

Changes to the bindings, `ttl_seconds`, `max_ttl_seconds` and
`max_keys_per_client` apply only to new key exchanges: existing keys keep
working until they expire. To cut them off, revoke them with
[`POST /ccproxy/v1/keys/revoke`](#post-ccproxyv1keysrevoke) by `role` or
`subject`.

### DELETE /ccproxy/v1/roles/{name}

204. Deletes every key issued under the role with it, subject to the
[propagation delay](#propagation-delay).

## Keys

### Key

| Field | Type | Notes |
|---|---|---|
| `id` | string | UUID |
| `role` | string | |
| `subject` | string | Caller's Vault entity ID |
| `client_name` | string | Caller's `<namespace>/<serviceaccount>`; empty when the token carries no service account |
| `issued_at`, `expires_at` | time | |
| `revoked_at` | time or `null` | |
| `revoked_reason` | string | Empty unless revoked; `admin` via this API, `max_keys_per_client` when displaced |
| `last_used_at` | time or `null` | Written by each replica about once a minute |

Key material and hashes are never returned.

Revoked and expired keys are deleted by the first purge run after
[`KEY_RETENTION`](../README.md#configuration) (default `720h`) has passed
since they expired or were revoked; purges run every `KEY_REAPER_INTERVAL`
(default `1h`). After that `GET /ccproxy/v1/keys` no longer lists them and
`DELETE /ccproxy/v1/keys/{id}` returns 404.

### Propagation delay

These changes reach existing keys on each replica within 30 seconds, the
life of its cached key:

- `DELETE /ccproxy/v1/keys/{id}` and `POST /ccproxy/v1/keys/revoke`
- `DELETE /ccproxy/v1/roles/{name}`
- `PUT /ccproxy/v1/roles/{name}` with a changed `subscriptions` list
- `PUT /ccproxy/v1/subscriptions/{alias}` with a changed `enabled`, or with
  a new `name`

A key whose role has no enabled subscription gets a 503 `api_error` on every
request.

While the database cannot answer, a replica keeps serving a cached key as it
was for 30 seconds plus a 5-minute stale grace, so up to 5 minutes 30
seconds; see the [README](../README.md#keys).

### GET /ccproxy/v1/keys

Newest first. Each query parameter may appear at most once; others are a 400.

| Parameter | Notes |
|---|---|
| `role` | Role name |
| `subject` | 1-128 characters of `A-Za-z0-9._:-` |
| `active` | `true`: unrevoked and unexpired; `false`: revoked or expired |
| `limit` | 1 to 5000; default 1000 |

```json
{"keys": [Key, ...], "truncated": false}
```

`truncated` is `true` when more keys matched than `limit`; raise it or narrow
the filter.

### DELETE /ccproxy/v1/keys/{id}

Revokes one key and returns its `Key`. Revoking a revoked key returns 200
with its original `revoked_at` and `revoked_reason`. An unknown or non-UUID
id is a 404. See [Propagation delay](#propagation-delay).

### POST /ccproxy/v1/keys/revoke

Revokes every unrevoked key matching all the given fields, expired ones
included. At least one field is required. See
[Propagation delay](#propagation-delay).

| Field | Type | Notes |
|---|---|---|
| `role` | string | Role name |
| `subject` | string | Same rule as the list filter |

```json
{"role": "agents", "subject": "<entity-id>"}
```

```json
{"revoked": 3}
```

## Go client

`adminapi.Client{Endpoint, Token, HTTPClient}` calls these endpoints.

- `Endpoint` is the base URL, such as `https://ccproxy.example.com`: https,
  or http only to `localhost` or a loopback IP; no query, fragment or
  userinfo. `/ccproxy/v1` is appended.
  `adminapi.ValidateEndpoint` applies the same rules.
- Path segments are escaped; empty, `.` and `..` are refused before sending.
- Redirects are not followed. A non-2xx response is an `*adminapi.APIError`
  with `Status`, `Type` and `Message`; `adminapi.IsNotFound` matches
  `not_found_error`.
- Responses over 8 MiB are rejected.
- `adminapitest.NewServer(t)` serves the real admin handler over an
  in-memory store on 127.0.0.1 and returns a matching client, for tests.

## CLI

`ccproxy admin` takes the endpoint from `--endpoint` or `CCPROXY_ENDPOINT`,
and the token from `CCPROXY_TOKEN` or `--token-file` (`-` reads stdin);
there is no `--token` flag. `-o json` prints the API's JSON instead of a
table.

| Command | Endpoint |
|---|---|
| `subscription list` / `get <alias>` / `delete <alias>` | subscriptions |
| `subscription put <alias> (--name N [--enabled=false] [--token-expires-at T] \| -f FILE)` | `PUT` subscription |
| `role list` / `get <name>` / `delete <name>` | roles |
| `role put <name> (--ttl D --max-ttl D [--subscriptions A,B] [--max-keys-per-client N] [--bound-service-accounts NS/SA,...] [--bound-groups G,...] [--bound-entities ID,...] \| -f FILE)` | `PUT` role |
| `key list [--role R] [--subject S] [--active=true\|false] [--limit N]` | `GET` keys |
| `key revoke <id>` | `DELETE` key |
| `key revoke-all [--role R] [--subject S]` | bulk revoke; needs one of them |

`-f` reads the request body from a JSON file (`-` for stdin) and cannot be
combined with the field flags; use it to keep a subscription name off argv
and out of shell history. Role `--ttl` and `--max-ttl` take Go durations in
whole seconds, such as `24h`.
