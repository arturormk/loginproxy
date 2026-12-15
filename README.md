# LoginProxy

Authentication and session management as an independent infrastructure
service. Applications run behind LoginProxy and receive a verified user UUID
and session UUID in trusted HTTP headers. They never see usernames, passwords
or session credentials.

See [docs/BLUEPRINT.md](docs/BLUEPRINT.md) for the architecture and
[docs/adr/](docs/adr/) for the decisions made during implementation.

> **Status: Milestone 1 (minimum functional proxy).** Routing, trusted
> ingress, header sanitisation and streaming proxying work. Authentication
> does not exist yet. Not for production use.

## Layout

| Path | Contents |
|---|---|
| `cmd/loginproxy` | the server |
| `cmd/loginproxyctl` | administration CLI (currently `config check`) |
| `internal/config` | strict YAML loading and validation |
| `internal/protocol` | reserved header namespace |
| `internal/proxy` | ingress checks, route resolution, sanitisation, proxying |
| `examples/refapp` | reference downstream application (development only) |
| `deploy/nginx` | example NGINX configuration |
| `deploy/systemd` | hardened systemd unit |
| `loginproxy.example.yaml` | annotated configuration |

## Build and test

```sh
make check   # gofmt, go vet, go test
make race    # tests with the race detector
make build   # bin/loginproxy, bin/loginproxyctl, bin/refapp
```

## Try it

```sh
./bin/refapp -listen 127.0.0.1:8081 -name demo &
./bin/loginproxyctl config check --config loginproxy.example.yaml
./bin/loginproxy -config loginproxy.example.yaml &

# NGINX would normally set the route header; here curl stands in for it.
curl -H 'X-Gateway-Route: demo' -H 'X-Auth-User-Id: forged' localhost:9000/whoami
curl -i -H 'X-Gateway-Route: demo' localhost:9000/leak
```

The forged identity never reaches the application, and the reserved headers
that `/leak` sets never reach the client.
