# OVH DynDNS

Go service that pushes the home public IPv4 to OVH DynHost records. Web page and
JSON API. See README.md for running and settings. General rules for personal
apps: `../../CLAUDE.md`.

## Use the running service

Read `GET /openapi.json` first, then call the API with `curl`. The spec lists
every operation with its side effects. Never print or commit DynHost passwords.

## Code

| Package | Role |
|---|---|
| `internal/store` | `config.json` in `DATA_DIR`: settings, hosts, last status. Atomic writes, mode 0600 |
| `internal/publicip` | Public IPv4 from plain-text sources, IPv4-only dialer, rejects private ranges |
| `internal/ovh` | DynDNS GET with basic auth; `Parse` maps answers to OK / temporary / permanent |
| `internal/syncer` | Timer loop and update rules (below), in-memory activity log |
| `internal/api` | Handlers, embedded `web/index.html` and `web/openapi.json` |

Update rules (`syncer.syncHost`):
- Skip a host when OVH already accepted the current IP (`good`/`nochg`). This
  avoids OVH `abuse` blocks.
- A permanent error (`badauth`, `nohost`, `notfqdn`, `abuse`) sets `Blocked`;
  automatic runs skip it. Editing the host, changing the default login, a forced
  sync or a single-host sync clears it.
- Temporary errors (`911`, `dnserr`, network) are retried at the next run.

## Rules

- When you add or change an endpoint, update `internal/api/web/openapi.json`.
  `TestSpecMatchesRoutes` fails when the spec and the routes differ.
- Standard library only. `gofmt`, `go vet`, `go test -race ./...` must pass.
- The repo is public: use `example.com` in tests and docs, never real hostnames
  or logins. Machine values go in `CLAUDE.local.md` (gitignored).
- Test locally without touching DNS: run a fake endpoint and set
  `OVH_ENDPOINT=http://127.0.0.1:<port>/nic/update`.
