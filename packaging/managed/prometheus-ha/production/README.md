# Production adoption: `prom.fpl.dev`

The `prometheus-ha` recipe's default mode is a **loopback preview**: it never
binds a public interface and its TSDB is disposable. Production at
`prom.fpl.dev` is an existing, data-bearing Prometheus on Batty; this directory
records the bounded hardening applied to it without replacing its 21 GiB TSDB or
creating a second service.

## What was already there

- Cloudflare DNS: `prom.fpl.dev` is proxied through the same `*.fpl.dev` zone.
- Palisade L7: `prom.fpl.dev` already had a route to `192.168.1.40:9999` with
  Vouch SSO, and the certificate covers `*.fpl.dev`.
- Batty `mon` stack: `prom/prometheus` with `/home/ajmwagar/mon/volumes/prometheus`.
- No DNS, certificate or hostname was created by this change.

Do **not** repoint this hostname at the loopback preview recipe. The preview's
`metrics-qual` app is synthetic qualification data and must not become
production history.

## Applied hardening

| Control | Applied value |
|---|---|
| Public ingress | Existing Palisade Vouch route, now explicitly `?scope=mcp:read` |
| ACL authority | Existing FPL Auth member grants; only identities with `mcp:read` pass |
| Backend bind | `192.168.1.40:9999` instead of `0.0.0.0:9999` |
| Direct tailnet/backend | Refused; the backend is only the Palisade LAN hop |
| Admin API | Prometheus default: disabled (`web.enable-admin-api=false`) |
| Lifecycle | Prometheus default: disabled (`web.enable-lifecycle=false`) |
| External URL | `https://prom.fpl.dev` |
| Retention time | `15d` |
| Retention size | `30GB` |
| TSDB | Existing persistent volume preserved across restart |
| Service lease | `kind=prometheus`, endpoint `https://prom.fpl.dev`, capabilities `prometheus.query prometheus.ui`, `auth=vouch`, `acl=mcp:read` |

The public route remains default-deny for every path because Palisade applies
Vouch before forwarding: `/`, `/graph`, `/metrics`, `/api/v1/*`, `/static/*`,
`/-/healthy`, `/-/ready`, `/-/quit` and `/api/v1/admin/*` all redirect anonymous
callers to `sso.fpl.dev`. Prometheus itself does not expose an unauthenticated
exception path.

## Source snippets

- `palisade-prom-route.toml` — the auth block the route owner applies to
  `[server.prom]`.
- `mycelium-prometheus-lease.service` — lease renewal unit. Replace
  `@NODE_ID@` with the Batty Mycelium node id and install under
  `~/.config/systemd/user/`.

Runtime backups made on Batty:

```text
/home/ajmwagar/palisade/gsg_conf/config.toml.bak-prom-acl-20261211T123425Z
/home/ajmwagar/mon/docker-compose.yml.bak-prom-secure-20261211T123425Z
```

## Rollback

Restore both backups and reload only the affected services:

```sh
sudo cp -a /home/ajmwagar/palisade/gsg_conf/config.toml.bak-prom-acl-20261211T123425Z \
  /home/ajmwagar/palisade/gsg_conf/config.toml
sudo docker compose -f /home/ajmwagar/mon/docker-compose.yml up -d --no-deps prometheus
# POST /reload on the Palisade admin listener with PALISADE_ADMIN_TOKEN
sudo systemctl --user disable --now mycelium-prometheus-lease.service
```

Do not delete the TSDB volume during rollback.

## Remaining exact blocker

The lane has no valid authorized FPL SSO browser session or token. Anonymous
denial, spoofed-header denial, Vouch 401s, DNS, TLS, backend isolation and
restart/discovery were verified. Positive authenticated UI/PromQL through the
public ingress still needs the owner's normal `sso.fpl.dev` login with an
identity holding `mcp:read`.
