# ccproxy

Anthropic-compatible proxy that issues virtual API keys backed by Claude subscriptions.

**Status:** early development. With `DB_HOST` set, requests are checked against
the keys in the Postgres store; without it, against a fixed set of keys from a
development config file. Setup-tokens can come from Vault instead of the config
file. With `OIDC_ISSUER_URL` set, callers exchange a Vault identity token for a
key.

Claude Code is the only supported client. ccproxy never changes a request's
identity, user agent or system prompt.

## Usage

```bash
make build
./dist/ccproxy serve
```

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Liveness |
| `GET /readyz` | Readiness |
| `POST /v1/messages` | Proxied to the upstream |
| `POST /v1/messages/count_tokens` | Proxied to the upstream |
| `GET /v1/models` | Proxied to the upstream |
| `POST /ccproxy/v1/keys` | Issues a key; only with `OIDC_ISSUER_URL` set, otherwise 404 |
| `/ccproxy/v1/...` | [Admin API](docs/api.md): subscriptions, roles and keys; only with `OIDC_ISSUER_URL` set, otherwise 404 |

The virtual key is read from `x-api-key` or `Authorization: Bearer`. An unknown
key gets a 401 and is never forwarded. Upstream, ccproxy removes both headers,
sends `Authorization: Bearer <oauth_token>` and adds `oauth-2025-04-20` to the
client's `anthropic-beta` flags. Everything else, including streamed events and
error responses, passes through unchanged. Bodies and credentials are never
logged.

Every other path returns 404. With `OIDC_ISSUER_URL` set, an unknown
`/ccproxy/v1/` path is checked for an admin identity token first, so it
answers 401 without one and 404 with one. `/readyz` returns 503 while
neither `DB_HOST` nor `DEV_CONFIG_FILE` is set, until the first Vault login
succeeds when Vault is configured, or until the database has first been
opened when `DB_HOST` is set. A database that
stops answering pings after that does not make the replica unready, so during
an outage the Service keeps routing to it and cached keys keep working through
the stale grace.
On SIGINT or SIGTERM the server stops accepting connections and
waits up to `DRAIN_TIMEOUT` for requests in flight, so streamed responses can
finish. Key last-used times are written once when the signal arrives and once
more after the drain; both writes share a deadline 10 seconds after the
signal, except that the write after the drain always gets at least 2 seconds.
The database driver then takes up to 15 seconds more to close connections
whose queries timed out. So with a database that does not answer, ccproxy
exits at most 17 seconds after the later of the drain's end and 10 seconds
after the signal, that is within `DRAIN_TIMEOUT` plus 27 seconds. A second
signal ends it at once. In Kubernetes, set `terminationGracePeriodSeconds` to
at least `DRAIN_TIMEOUT` plus 27 seconds, for example `DRAIN_TIMEOUT` plus 30
seconds.

ccproxy waits up to 10 minutes for the upstream's response headers, the same
as Claude Code's default `API_TIMEOUT_MS`, which bounds each request attempt's
wait for headers, not how long a stream runs. A non-streaming reply sends its
headers only once it is generated. ccproxy sets no timeout on the response
body; only the shutdown drain can end a stream early.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `LISTEN_ADDR` | `:8000` | Listen address |
| `METRICS_ADDR` | `:9090` | Listen address of the Prometheus `/metrics` endpoint; empty disables it |
| `PRICING_FILE` | unset | JSON file of model prices that add to or replace the built-in ones for `ccproxy_cost_usd_total`; read only when metrics are on, and an invalid file stops startup. See [Cost estimate](#cost-estimate) |
| `UPSTREAM_URL` | `https://api.anthropic.com` | Anthropic API base URL |
| `DEV_CONFIG_FILE` | unset | Development config file, only without `DB_HOST`; with neither set every API request is rejected |
| `DRAIN_TIMEOUT` | `10m` | Longest wait for requests in flight at shutdown, as a Go duration |
| `VAULT_ADDR` | unset | Vault or OpenBao address; set it to read setup-tokens from Vault. Must be https unless `VAULT_ALLOW_INSECURE_HTTP=true` |
| `VAULT_ALLOW_INSECURE_HTTP` | `false` | Allow an `http://` `VAULT_ADDR` or `VAULT_SKIP_VERIFY=true` |
| `VAULT_K8S_ROLE` | `ccproxy` | Kubernetes auth role |
| `VAULT_K8S_MOUNT` | `kubernetes` | Kubernetes auth mount path |
| `VAULT_K8S_TOKEN_PATH` | `/var/run/secrets/kubernetes.io/serviceaccount/token` | Service-account JWT, re-read at each login; point it at a projected token if the role checks the audience |
| `VAULT_KV_MOUNT` | `kv` | KV v2 mount |
| `VAULT_SUBSCRIPTIONS_PATH` | `service/ccproxy/subscriptions` | KV path holding one secret per subscription, field `oauth_token` |
| `VAULT_DB_CREDENTIALS_PATH` | unset | Optional KV path of the Postgres credentials, fields `username` and `password`; must not be under `VAULT_SUBSCRIPTIONS_PATH`. Required when `DB_HOST` is set |
| `VAULT_CACHE_TTL` | `5m` | How long a secret read from Vault is reused |
| `VAULT_REQUEST_TIMEOUT` | `10s` | Longest wait for one Vault login or secret read, retries included |
| `DB_HOST` | unset | Postgres host name or IP address, without a port; set it to check keys against the store. Needs `VAULT_ADDR` and `VAULT_DB_CREDENTIALS_PATH` |
| `DB_PORT` | `5432` | Postgres port |
| `DB_NAME` | unset | Database name; required when `DB_HOST` is set |
| `DB_SSLMODE` | `verify-full` | libpq `sslmode`; set `PGSSLROOTCERT` to trust a private CA |
| `KEY_RETENTION` | `720h` | How long a key is kept after it expires or is revoked before it is deleted, as a Go duration |
| `KEY_REAPER_INTERVAL` | `1h` | Time between purges of keys past `KEY_RETENTION`, at least `1m`; the first purge starts at a random point in the first interval, and only one replica purges at a time |
| `OIDC_ISSUER_URL` | unset | Issuer of callers' Vault identity tokens, such as `https://vault.example.com/v1/identity/oidc`; its JWKS checks each token's signature. Set it to serve key exchange; needs `DB_HOST`. Fetched with the TLS settings of the `VAULT_*` client variables such as `VAULT_CACERT`. Must be https unless `VAULT_ALLOW_INSECURE_HTTP=true` |
| `OIDC_AUDIENCE` | `ccproxy` | `aud` a caller's identity token must carry |
| `OIDC_ADMIN_AUDIENCE` | `ccproxy-admin` | `aud` an admin API caller's identity token must carry; must differ from `OIDC_AUDIENCE` |
| `SUBSCRIPTION_COOLDOWN` | `1m` | How long a subscription is skipped after an upstream 401, or a rate-limit 429 without a reset time; at least `1s` |
| `SUBSCRIPTION_COOLDOWN_MAX` | `1h` | Longest cooldown, including one from a reset header; at least `SUBSCRIPTION_COOLDOWN` |
| `FAILOVER_MAX_BODY_BYTES` | `16777216` | Largest request body buffered so the request can be retried on another subscription; `0` retries only requests without a body; at most `1073741824` |
| `FAILOVER_BODY_BUDGET_BYTES` | `67108864` | Most request-body bytes buffered for retries at once across all requests; at least `FAILOVER_MAX_BODY_BYTES` |

### Database

When `DB_HOST` is set, ccproxy reads the username and password from Vault,
connects and applies migrations in the background, retrying with backoff from
1 second up to 30 seconds, so `/healthz` answers at once and a database outage
does not restart the process. Connecting is cut off after 30 seconds and
migrations, including the wait for another replica's migration lock, after 5
minutes. Each retry asks for the credentials again, so a password rotated
during an outage is used once `VAULT_CACHE_TTL` expires; a retry after the
database rejected the password reads Vault past the cache.

Once open, the database is pinged every 10 seconds. After a minute of failed
pings, logged when they start and stop failing, ccproxy opens a new pool with credentials read from Vault past the cache
and swaps it in; the old pool keeps serving until then, and a lookup that
lands on it just as it is closed is retried on the new one. A rotated password
leaves the old pool's open sessions working, so pings can keep passing while
new connections are refused: as soon as a ping or key lookup is refused for
its credentials (SQLSTATE `28P01` or `28000`), ccproxy reopens the pool the
same way, at most once every 30 seconds, without a restart. The old pool is
closed in the background once its connections in use are returned.

### Keys

With `DB_HOST` set, a request's key must start with `sk-ccp-`; its SHA-256 is
looked up in the store. The key must be neither revoked nor expired and its
role must exist. A role lists subscriptions by alias, never by name, so a
subscription's name can change without touching its roles. A role without an
enabled subscription gets a 503; see
[Subscription selection and failover](#subscription-selection-and-failover). Each replica caches an accepted key for 30
seconds and a rejected one for 5 seconds, so a revocation takes effect within
30 seconds. A cached key past its expiry is rejected without a lookup.

While the database cannot answer, a key accepted in the last 30 seconds plus a
5-minute stale grace keeps working; any other key gets a 503, never a 401, so
ccproxy fails closed without telling the client its key is bad. For 5 seconds
after a failed lookup such cached keys are served without asking the database
again, so a hanging database does not hold every request for the 2-second
lookup timeout.

Each accepted request, cached or not, records when its key was last used in
memory; every minute, when a shutdown signal arrives and once more after the
drain, each replica writes the latest time per key to the store's
`last_used_at` in one statement, so requests never wait on the database. A
failed write is retried on the next flush; one after the drain is logged as
lost. Each replica holds at most 100,000 keys between flushes; uses of further
keys are dropped and logged.

### Subscription selection and failover

A request goes to one of its role's enabled subscriptions, picked by a
rendezvous hash of its `x-claude-code-session-id` header, or of the key's
subject and client name when the header is absent. Every replica picks the
same subscription for a session, which keeps the upstream prompt cache warm,
and disabling a subscription moves only the sessions that were on it. The
role's order does not matter.

An upstream 401, or a 429 with `anthropic-ratelimit-unified-status: rejected`
(or with other `anthropic-ratelimit-unified-*` headers but no status), cools
that subscription on the replica that saw it: new requests skip
it, by alias, until the cooldown ends. A 429 sets the cooldown from
`anthropic-ratelimit-unified-reset` (Unix seconds), else `retry-after`, else
`SUBSCRIPTION_COOLDOWN`; a 401 always uses `SUBSCRIPTION_COOLDOWN`. Every
cooldown is capped at `SUBSCRIPTION_COOLDOWN_MAX`. A 401 also drops the
subscription's cached setup-token, so a rotated one is read from Vault at
once. Any other 429, such as one without those headers or with status
`allowed` or `allowed_warning`, is not a subscription limit: it is passed
through and cools nothing. When no subscription that is not cooling can
supply a setup-token, the one whose cooldown ends first is tried anyway, and
if its setup-token cannot be read, the next whose cooldown ends first.

If nothing has reached the client yet, a request that cooled its subscription
is sent once more, to the next subscription in its rendezvous order that is
not cooling; if there is none, or the retry fails too, the upstream's answer
is passed through. To be resent, a request body is buffered in memory up to
`FAILOVER_MAX_BODY_BYTES`, and only while all buffered bodies fit in
`FAILOVER_BODY_BUDGET_BYTES`; otherwise it is streamed and never retried. A
body is not buffered when the role has one subscription, and is dropped once
the request can no longer be retried. A response that has started streaming
is never retried. If a subscription's setup-token cannot be read from Vault,
that subscription cools for `SUBSCRIPTION_COOLDOWN` and the next one is used;
a retry happens only if its target's token can be read. Cooldowns and retries
are logged by alias, never by subscription name.

### Metrics

`GET /metrics` on `METRICS_ADDR`, not on the API listener, serves Prometheus
metrics. Labels are bounded: `subscription` is always the alias, never the
name; `model` is the model family and version, such as `claude-sonnet-4-5`, or
`other`; `client` is the key's `<namespace>/<serviceaccount>`, else its
entity, and becomes `other` past 200 distinct values per replica. Keys,
tokens and session ids are never labels.

| Metric | Labels |
|---|---|
| `ccproxy_requests_total` | `role`, `subscription`, `model`, `status`, `class` (`ok`, `client_error`, `auth`, `rate_limited`, `upstream_error`, `unavailable`, `cancelled`) |
| `ccproxy_tokens_total` | `role`, `subscription`, `model`, `client`, `type` (`input`, `output`, `cache_creation`, `cache_read`) |
| `ccproxy_cost_usd_total` | `role`, `subscription`, `model`, `client` |
| `ccproxy_cost_unpriced_tokens_total` | `model` |
| `ccproxy_request_duration_seconds` | `role`, `subscription`, `model` |
| `ccproxy_time_to_first_byte_seconds` | `role`, `subscription`, `model` |
| `ccproxy_streams_in_flight` | |
| `ccproxy_keys_issued_total` | `role` |
| `ccproxy_keys_active` | `role`; read from the store every 2 minutes, the same on every replica |
| `ccproxy_key_cache_total` | `result` (`hit`, `miss`, `stale`, `negative`) |
| `ccproxy_auth_rejected_total` | `reason` (`missing`, `invalid`, `unavailable`, `no_subscription`) |
| `ccproxy_subscription_ratelimit_utilization` | `subscription`, `window` |
| `ccproxy_subscription_ratelimit_remaining` | `subscription`, `window` |
| `ccproxy_subscription_ratelimit_reset_timestamp_seconds` | `subscription`, `window` |
| `ccproxy_subscription_cooldown_seconds` | `subscription` |
| `ccproxy_subscription_token_expiry_timestamp_seconds` | `subscription` |
| `ccproxy_db_errors_total` | |
| `ccproxy_vault_refresh_errors_total` | `reason` (`not_found`, `missing_field`, `denied`, `login_rejected`, `unavailable`, `other`) |

Token counts come from the `usage` of `/v1/messages` responses: a JSON body,
or the `message_start` and `message_delta` events of a stream, read as the
bytes pass without holding the stream back. Compressed responses are not
read. The rate-limit gauges hold the last `anthropic-ratelimit-unified-*`
headers seen per subscription: `<window>-utilization`, `-remaining` and
`-reset` for each window the upstream sends, such as `5h` or `7d`, and the
unprefixed ones as window `overall`.

#### Cost estimate

`ccproxy_cost_usd_total` is an estimate of what the same tokens would cost at
Anthropic's API list prices, in USD. Subscriptions are not billed per token,
so it is not a bill: use it to compare usage across roles, clients and models.
It has the labels of `ccproxy_tokens_total` without `type`.

Each response's usage is priced by its model label: input, cache read and
output tokens at their rates, and cache writes at the 5-minute or 1-hour rate
from `usage.cache_creation`; cache writes without that breakdown are priced at
the 5-minute rate. Claude Haiku 5.5 prices the whole request at its higher
tier when the prompt (input plus cache read plus cache write tokens) exceeds
100,000 tokens. Tokens of a model with no price add no cost and are counted
in `ccproxy_cost_unpriced_tokens_total` instead. Not modelled: the fast mode
premium, the 1.1x `inference_geo` multiplier and server tool charges such as
web search.

`PRICING_FILE` adds or replaces models, keyed by model label, in USD per
million tokens. Every rate is required and must be a non-negative number;
`tier` is optional and prices the whole request at its rates when the prompt
exceeds `above_prompt_tokens`:

```json
{
  "claude-opus-4-8": {"input": 5, "cache_write_5m": 6.25, "cache_write_1h": 10, "cache_read": 0.5, "output": 25},
  "claude-haiku-5-5": {
    "input": 0.1, "cache_write_5m": 0.125, "cache_write_1h": 0.2, "cache_read": 0.01, "output": 0.5,
    "tier": {"above_prompt_tokens": 100000, "input": 0.5, "cache_write_5m": 0.625, "cache_write_1h": 1, "cache_read": 0.05, "output": 2.5}
  }
}
```

Estimated spend per role over the last day:

```promql
sum by (role) (increase(ccproxy_cost_usd_total[1d]))
```

### Key exchange

`POST /ccproxy/v1/keys` issues a key to a caller holding a Vault identity
token whose `aud` is `OIDC_AUDIENCE`:

```bash
curl -X POST https://ccproxy.example.com/ccproxy/v1/keys \
  -H "Authorization: Bearer $(vault read -field=token identity/oidc/token/<oidc-role>)" \
  -d '{"role":"agents","ttl":"24h"}'
```

`<oidc-role>` is the Vault identity token role the operator provisions for
`OIDC_AUDIENCE`.

`ttl` is optional, a Go duration of at least `1s`; without it the key lives
for the role's `ttl`, and a longer one is cut to the role's `max_ttl`. The
token's `k8s.ns`/`k8s.sa` claims (as `<namespace>/<serviceaccount>`),
`groups` and `sub` are matched against the role's bound service accounts,
groups and entities. The key is recorded against `sub`; when the role sets
`max_keys_per_client`, issuing a key revokes that subject's oldest active keys
under the role so at most that many remain.

A 201 response returns the key once; only its SHA-256 is stored, and it is
never logged:

```json
{"id": "<uuid>", "key": "sk-ccp-...", "expires_at": "2026-12-29T00:00:00Z"}
```

| Status | Meaning |
|---|---|
| 400 | Body is not `{"role": ..., "ttl": ...}` or `ttl` is invalid |
| 401 | Missing or invalid identity token |
| 403 | The role does not exist or does not admit the caller; the two are not told apart |
| 413 | Body over 4 KiB |
| 503 | The issuer's keys or the database cannot be reached |

Errors use the same JSON shape as the proxied API's.

### Using ccproxy from a pod

`ccproxy key` runs the exchange for a pod: it logs in to Vault with the pod's
service-account token, reads an identity token and exchanges it for a key.

| Command | Does |
|---|---|
| `ccproxy key print` | Prints the key, for `$(...)` |
| `ccproxy key print --env` | Prints `export` lines for `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` |
| `ccproxy key exec -- <command> [args...]` | Replaces itself with the command, those three variables set |
| `ccproxy key install <dir>` | Copies its own binary to `<dir>/ccproxy`, so an init container can share it |

`--role` overrides `CCPROXY_ROLE`, `--ttl` asks for another lifetime, capped
at the role's `max_ttl`, and `--timeout` (default `30s`) bounds the three
steps together. An error names the step that failed (`config`,
`vault login`, `identity token` or `exchange`) and never holds a token or key.

Both variables carry the key: Claude Code sends `ANTHROPIC_AUTH_TOKEN` as a
bearer token, used without the interactive approval prompt an API key gets,
while `--bare` mode and the Anthropic SDKs read `ANTHROPIC_API_KEY`.

| Variable | Default | Purpose |
|---|---|---|
| `CCPROXY_URL` | required | ccproxy base URL; also becomes `ANTHROPIC_BASE_URL` |
| `CCPROXY_ROLE` | required | ccproxy role to ask for |
| `CCPROXY_OIDC_ROLE` | `ccproxy` | Vault identity token role, whose audience is `OIDC_AUDIENCE` |
| `VAULT_ADDR` | required | Vault address; https unless `VAULT_ALLOW_INSECURE_HTTP=true` |
| `VAULT_TOKEN` | unset | Skips the login when set |
| `VAULT_NAMESPACE` | unset | Vault namespace for the login, identity token and revoke requests |
| `VAULT_K8S_MOUNT` | `kubernetes` | Kubernetes auth mount path |
| `VAULT_K8S_ROLE` | `default` | Kubernetes auth role |
| `VAULT_K8S_TOKEN_PATH` | `/var/run/secrets/vault/token`, else `/var/run/secrets/kubernetes.io/serviceaccount/token` | Service-account JWT |

`VAULT_CACERT` and the other Vault TLS variables apply to Vault only; ccproxy
is reached with the system trust roots.

The ccproxy image has no shell, so copy the binary into the Claude Code
container with an init container and wrap the command:

```yaml
spec:
  serviceAccountName: agent
  initContainers:
    - name: ccproxy
      image: ghcr.io/iuclabs/ccproxy:<tag>
      args: [key, install, /ccproxy]
      volumeMounts: [{name: ccproxy, mountPath: /ccproxy}]
  containers:
    - name: claude
      image: <claude-code-image>
      command: [/ccproxy/ccproxy, key, exec, --, claude, -p, "..."]
      env:
        - {name: VAULT_ADDR, value: https://vault.example.com}
        - {name: VAULT_K8S_ROLE, value: agent}
        - {name: CCPROXY_URL, value: http://ccproxy.ccproxy.svc:8000}
        - {name: CCPROXY_ROLE, value: agents}
      volumeMounts:
        - {name: ccproxy, mountPath: /ccproxy, readOnly: true}
        - {name: vault-token, mountPath: /var/run/secrets/vault, readOnly: true}
  volumes:
    - name: ccproxy
      emptyDir: {}
    - name: vault-token
      projected:
        sources:
          - serviceAccountToken: {path: token, audience: vault, expirationSeconds: 600}
```

A key is fetched once, at start, and lives for the role's `ttl` (or `--ttl`);
a process that outlives it gets 401s and should be restarted. A shell can use
`env=$(ccproxy key print --env) && eval "$env"` instead of `exec`; a bare
`eval "$(...)"` succeeds even when the fetch fails.

### Admin API

The admin API and the `ccproxy admin` CLI manage subscriptions, roles and
keys with a Vault identity token whose `aud` is `OIDC_ADMIN_AUDIENCE`. See
[docs/api.md](docs/api.md) for every endpoint, field and status code.

```bash
export CCPROXY_ENDPOINT=https://ccproxy.example.com
vault read -field=token identity/oidc/token/<admin-oidc-role> | ccproxy admin --token-file - role list
ccproxy admin subscription put team-a -f sub.json   # {"name": "user@example.com"}
ccproxy admin role put agents --subscriptions team-a --ttl 24h --max-ttl 720h --bound-groups admins
ccproxy admin key list --role agents --active
ccproxy admin key revoke-all --subject <entity-id>
```

`<admin-oidc-role>` is the Vault identity token role the operator provisions
for the admin audience.

### Vault

ccproxy logs in with its service-account JWT and logs in again at two thirds of
the token's lease, or after a 403, at most once every 30 seconds. A denied or
rejected login is not retried by requests for 30 seconds. A subscription's
setup-token is read from
`<VAULT_KV_MOUNT>/data/<VAULT_SUBSCRIPTIONS_PATH>/<name>`, with the name
escaped in the URL, and cached for `VAULT_CACHE_TTL`, or until the upstream
answers 401 for it.

While Vault is unreachable, slow (past `VAULT_REQUEST_TIMEOUT`), rate-limiting
or answering 5xx, including during login, a cached secret is served for up to
an hour past its TTL. A request holding a cached copy waits at most a second
for a refresh before the copy is served; the refresh carries on in the
background. After a failed refresh ccproxy waits 30 seconds before
asking Vault again and serves the cached copy meanwhile, logging one warning
per attempt. A deleted secret or a denied read is never served from cache; a
denial is remembered for 30 seconds. Subscription names never appear in logs or
errors.

The standard Vault client variables such as `VAULT_CACERT`, `VAULT_CAPATH`,
`VAULT_CLIENT_CERT`, `VAULT_TLS_SERVER_NAME` and `VAULT_NAMESPACE` apply, with
these exceptions:

- `VAULT_TOKEN` and `VAULT_WRAP_TTL` are ignored.
- `VAULT_AGENT_ADDR` is rejected at startup: it would replace `VAULT_ADDR`.
- `VAULT_SKIP_VERIFY=true` is rejected unless `VAULT_ALLOW_INSECURE_HTTP=true`.

```bash
vault kv put kv/service/ccproxy/subscriptions/user@example.com oauth_token=<claude setup-token>
```

### Development config file

For development without a database; startup fails if `DB_HOST` is also set.
Omit `oauth_token` when `VAULT_ADDR` is set; startup fails if both are given.

```json
{
  "subscription": {"name": "user@example.com", "oauth_token": "<claude setup-token>"},
  "key_sha256": ["<sha256 hex of a virtual key>"]
}
```

Only the SHA-256 of each virtual key is stored. Pick any random key, then hash it:

```bash
key="sk-ccp-$(openssl rand -hex 32)"
printf %s "$key" | sha256sum
```

Point Claude Code at the proxy with `ANTHROPIC_BASE_URL=http://localhost:8000`
and the key in `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`.

## Development

```bash
make test         # unit tests with the race detector
make lint         # go vet and golangci-lint
make pre-commit   # every pre-commit hook
make docker       # load the image into the local Docker daemon
```

Database tests start a Postgres container and need Docker; `go test -short ./...` skips them.

## Releases

Maintainers run `make patch`, `make minor` or `make major` on an up-to-date
`main`. It publishes a GitHub release, which creates its `vX.Y.Z` tag. The tag
builds `ghcr.io/iuclabs/ccproxy:<tag>` with [ko](https://ko.build) and moves `latest`.
