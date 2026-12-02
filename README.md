# OVH DynDNS

Keeps OVH **DynHost** records pointed to the public IPv4 of your home network.
A small Go service with a web page and a JSON API described by an OpenAPI spec.

- Checks the public IP every 5 minutes (configurable).
- Sends an update to OVH only when the IP changed, so OVH does not flag the host.
- One DynHost login per domain, used by the domain and all its subdomains
  (the way OVH creates them). A host can also have its own login.
- Stops retrying a host after an error that a retry cannot fix (bad login,
  unknown record) until you edit it or sync it by hand.

## Run

```sh
docker run -d --name ovh-dyndns -p 8105:8080 \
  -v /DATA/AppData/ovh-dyndns/data:/data \
  ghcr.io/mystikxkemix/ovh-dyndns:latest
sudo chown -R 65532 /DATA/AppData/ovh-dyndns/data   # the container user
```

Or install it from the [ZimaOS app store](https://github.com/mystikxkemix/zimaos-appstore).

Then open `http://<server>:8105`:
1. **Add hosts**: paste the hostnames, one per line (`example.com`,
   `vpn.example.com`, ...), with the DynHost username and password of the domain
   (OVH Control Panel → your domain → DynHost → Manage access). The login is saved
   once for the domain and used by all its subdomains. Each hostname must already
   exist as a DynHost record in the OVH zone.
2. **Domain logins** lists the saved logins. When two match, the most specific
   wins (`lab.example.com` before `example.com`). A host with no login is not sent.

| Variable | Default | What it does |
|---|---|---|
| `PORT` | `8080` | HTTP port in the container |
| `DATA_DIR` | `/data` | Folder of `config.json` (settings, hosts, passwords, last status) |
| `API_TOKEN` | empty | When set, `/api/*` needs `Authorization: Bearer <token>` |
| `OVH_ENDPOINT` | `https://dns.eu.ovhapis.com/nic/update` | DynDNS update URL |

`config.json` holds the DynHost passwords (file mode `0600`). Keep the page on
your LAN, or set `API_TOKEN` and put it behind HTTPS.

## API

The spec is served at `GET /openapi.json` (OpenAPI 3.1), with `servers` set to
the address you used. Any client, Claude included, can drive the service from
it with plain HTTP. No MCP server needed.

```sh
curl -s http://server:8105/api/status
curl -s -X PUT http://server:8105/api/domains/example.com -H 'Content-Type: application/json' \
  -d '{"username":"example.com-home","password":"secret"}'
curl -s -X POST http://server:8105/api/hosts -H 'Content-Type: application/json' \
  -d '{"hostname":"home.example.com"}'
curl -s -X POST http://server:8105/api/sync -d '{"force":true}'
```

Passwords are write-only: the API never returns them.

## Develop

```sh
go test -race ./...
PORT=8105 DATA_DIR=./data go run ./cmd/ovh-dyndns
```

Code: `cmd/ovh-dyndns` (entry point), `internal/store` (JSON file),
`internal/publicip` (IP lookup), `internal/ovh` (DynDNS client),
`internal/syncer` (timer and update rules), `internal/api` (handlers, the page
in `web/index.html` and the spec in `web/openapi.json`, both embedded).

CI publishes `ghcr.io/mystikxkemix/ovh-dyndns:2.<merges into master>` on every
push to `master`.
