# ccproxy

Anthropic-compatible proxy that issues virtual API keys backed by Claude subscriptions.

**Status:** early development. The proxy forwards requests for one subscription
and a fixed set of keys from a development config file. A Postgres store for
subscriptions, roles and keys exists but is not wired in yet. Key issuance and
Vault are not implemented yet.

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

The virtual key is read from `x-api-key` or `Authorization: Bearer`. An unknown
key gets a 401 and is never forwarded. Upstream, ccproxy removes both headers,
sends `Authorization: Bearer <oauth_token>` and adds `oauth-2025-04-20` to the
client's `anthropic-beta` flags. Everything else, including streamed events and
error responses, passes through unchanged. Bodies and credentials are never
logged.

Every other path returns 404. On SIGINT or SIGTERM the server stops accepting
connections and waits up to 10 seconds for requests in flight. A second signal
ends it at once.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `LISTEN_ADDR` | `:8000` | Listen address |
| `UPSTREAM_URL` | `https://api.anthropic.com` | Anthropic API base URL |
| `DEV_CONFIG_FILE` | unset | Development config file; without it every API request is rejected |

### Development config file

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
