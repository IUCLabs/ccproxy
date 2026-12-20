# ccproxy

Anthropic-compatible proxy that issues virtual API keys backed by Claude subscriptions.

**Status:** early development. The server only exposes health endpoints so far;
proxying and key issuance are not implemented yet.

## Usage

```bash
make build
./dist/ccproxy serve
```

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Liveness |
| `GET /readyz` | Readiness |

Every other path returns 404. On SIGINT or SIGTERM the server stops accepting
connections and waits up to 10 seconds for requests in flight. A second signal
ends it at once.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `LISTEN_ADDR` | `:8000` | Listen address |

## Development

```bash
make test         # unit tests with the race detector
make lint         # go vet and golangci-lint
make pre-commit   # every pre-commit hook
make docker       # load the image into the local Docker daemon
```

## Releases

Maintainers run `make patch`, `make minor` or `make major` on an up-to-date
`main`. It publishes a GitHub release, which creates its `vX.Y.Z` tag. The tag
builds `ghcr.io/iuclabs/ccproxy:<tag>` with [ko](https://ko.build) and moves `latest`.
