# palisade

## Runtime feature flags

Modern ingress roles are gated by the reloadable top-level `[features]` table.
First-generation flags are off by default so existing static routes and single
upstreams keep their prior behavior until an operator opts in:

```toml
[features]
mcp_failover = true
mycelium_service_discovery = true
mycelium_bin = "/home/ajmwagar/.mycelium/bin/mycelium"
mycelium_service_refresh_secs = 15
```

`mcp_failover` enables health-gated multi-upstream selection and stateful-path
pinning; `mycelium_service_discovery` lets locations declare `service_kind` and
receive fresh upstream candidates from the Mycelium service catalog. Both are
reported by `/admin/capabilities` and `/config/summary`. See
[docs/feature-flags.md](docs/feature-flags.md) and
[docs/mcp-failover.md](docs/mcp-failover.md).

## Dynamic Shroud routes

Palisade's admin listener can receive the generation-fenced route set emitted by
Shroud Deploy. Configure these environment variables:

```text
PALISADE_ROUTE_BEARER_TOKEN=<dedicated high-entropy token>
PALISADE_ROUTE_SOURCE_NAME=fab-deploy
PALISADE_ROUTE_STATE_PATH=/var/lib/palisade/routes.json
PALISADE_ADMIN_ADDR=127.0.0.1:9443
```

The canonical publication URL is
`http://127.0.0.1:9443/deploy/routes`; capability discovery and verified drain
use `GET /deploy/routes/capabilities` and `POST /deploy/routes/drain`.
`/shroud/routes` remains a backward-compatible alias. All endpoints require
`Authorization: Bearer <token>`. The admin listener should remain private to the
host or control-plane network.

The admin address comes from `[admin].listen_addr` (default `127.0.0.1:9443`) or
the `PALISADE_ADMIN_ADDR` environment override; set an explicit loopback/private
address in production, and set `admin.enabled = false` to skip starting the
listener. A candidate can use a separate admin port, TLS `listen_addr`, and
copied route-state path without touching the live ingress. Invalid admin
addresses fail before the gateway starts.

Accepted source generations are written atomically to the state path. Palisade
rejects stale generations and different content under an accepted generation,
while identical retries receive the original acknowledgment. Each upstream is
probed from the ingress before a new generation is activated. An optional
owner-declared `readiness: {"path":"/healthz","expectedStatus":204}` on each
route upgrades the check from TCP connection to HTTP response validation at
that exact IP socket address. The request sends the route domain as Host and,
for TLS, uses the normal proxy trust roots and SNI override. Redirects are not
followed. Connection, TLS, HTTP-response and wrong-status failures or a total
two-second timeout reject the new generation without changing accepted state.
No credentials or response bodies are included in diagnostic errors.

Capability discovery advertises `httpUpstreamReadiness: true`. Upgrade Palisade
first, verify that capability, then upgrade Shroud's publisher. Upgraded Shroud
requires it and sends the deployment's existing health path/status; it must not
silently downgrade to TCP. Older route records remain readable and identical
generation retries remain idempotent. This is transport/application readiness,
not cryptographic proof of listener ownership: an unrelated listener returning
the exact healthy response still needs a separate ownership/reservation check.

Dynamic route
state is reconstructed on restart and merged with the static TOML routes.
Entries in the receiver-owned `dynamic.<sourceName>.*` namespace are generated,
not static ownership grants. Older saved config snapshots may contain them;
Palisade discards those copies before reconstructing accepted routes. Withdrawal
and restart therefore cannot resurrect a stale generated endpoint, and stale
copies do not prevent draining. Genuine static routes remain protected.

Drain verification is endpoint-scoped: withdraw the upstream in a newer route
generation, then request a drain with that accepted generation and the exact
published IP socket address. Pending outbound dials, HTTP streaming, TLS, and
WebSocket/HTTP2 upgrades retain an upstream lease until their socket is dropped.
Unrelated frontend or backend connections do not prevent acknowledgment.

Drain fences new admissions from stale routing snapshots. A later publication
explicitly reopens an endpoint; generation changes while waiting invalidate the
old request. Static routes and other dynamic sources cannot share a drained
endpoint. Verification returns a retryable conflict within eight seconds (five
seconds of socket waiting), below Shroud's ten-second request timeout. A timeout
is not permission to stop a VM or skip drain verification.

## Internal DNS

Palisade can render a managed hosts file for split-horizon internal DNS. The
intended shape is that public DNS still points at Cloudflare/Palisade, while
trusted LAN or tailnet resolvers point service hostnames at the internal
Palisade listener. SSO, auth, and routing policy stay in Palisade; traffic just
avoids the WAN/Cloudflare loop.

Example:

```toml
[admin]
listen_addr = "0.0.0.0:9443"
bearer_token_env = "PALISADE_ADMIN_TOKEN"
allow_mutation = true
allow_raw_config = false
allow_config_write = false

[dns]
palisade_addr = "100.80.85.10"
output_path = "/gsg_conf/dns/hosts.d/fpl.hosts"

[[dns.records]]
name = "bifrost.svc.fpl.dev"
addr = "192.168.1.40"

[dns.cloudflare]
zone_id = "cloudflare-zone-id"
api_token_env = "CLOUDFLARE_API_TOKEN"
target = "203.0.113.10"
type = "A"
proxied = true
ttl = 1
exclude_server_domains = ["admin.fpl.dev", "palisade-admin.fpl.dev"]

[[dns.cloudflare.records]]
name = "registry.fpl.dev"
type = "CNAME"
content = "public-palisade.fpl.dev"
proxied = true
```

By default, `[dns]` maps every configured `server.*.domain` to
`palisade_addr`. Use explicit `dns.records` for backend-only names such as
`*.svc.fpl.dev`.

The sample compose file includes dnsmasq as the internal resolver. Palisade
writes a hosts file into `gsg_conf/dns/hosts.d/`, and dnsmasq consumes that
directory with `hostsdir`, so DNS changes do not require Palisade to control the
dnsmasq container. dnsmasq is not configured as authoritative for all of
`fpl.dev`; generated host entries override known names, while unknown names can
still resolve through upstream DNS.

When `[dns.cloudflare]` is configured, Palisade can reconcile public Cloudflare
DNS records from the same service config. It creates missing records and patches
records whose content, TTL, or proxy status drifted. It does not delete unknown
records. Keep the Cloudflare token in the environment and scope it to DNS edit
for the target zone only. Use `exclude_server_domains` for admin or
internal-only hostnames that should resolve on the trusted network but should
not be published or reconciled in public Cloudflare DNS.

## Admin HTTP API

The admin API is the control plane for operators and MCP wrappers. Keep it
bound to loopback, LAN, or tailnet addresses only; do not put it behind public
DNS. By default it binds to `127.0.0.1:9443`, disables mutation endpoints, and
does not expose raw config reads/writes.

When Palisade runs in Docker, bind the admin listener inside the container to
`0.0.0.0:9443` and restrict exposure with the compose port binding, for example
`100.80.85.10:9443:9443` for tailnet-only access.

Safe endpoints:

```bash
curl http://127.0.0.1:9443/health
curl http://127.0.0.1:9443/admin/capabilities
curl http://127.0.0.1:9443/config/summary
curl http://127.0.0.1:9443/dns/hosts
curl http://127.0.0.1:9443/dns/cloudflare/desired
curl http://127.0.0.1:9443/docker/routes
```

Mutation endpoints require `admin.allow_mutation = true`; when
`admin.bearer_token_env` is set, every non-health endpoint also requires
`Authorization: Bearer <token>`.

```bash
curl -H "Authorization: Bearer $PALISADE_ADMIN_TOKEN" \
  -X POST http://127.0.0.1:9443/dns/apply
curl -H "Authorization: Bearer $PALISADE_ADMIN_TOKEN" \
  -X POST http://127.0.0.1:9443/dns/cloudflare/sync
curl -H "Authorization: Bearer $PALISADE_ADMIN_TOKEN" \
  -X POST http://127.0.0.1:9443/reload
```

Raw config endpoints are separately gated because they can expose or replace
secret-bearing paths and auth settings:

```bash
curl -H "Authorization: Bearer $PALISADE_ADMIN_TOKEN" \
  http://127.0.0.1:9443/config
curl -H "Authorization: Bearer $PALISADE_ADMIN_TOKEN" \
  -X PUT --data-binary @config.toml http://127.0.0.1:9443/config
```

Docker can be used to propose upstream route config, but DNS should not be
derived from container names. Use explicit labels for later route discovery,
for example:

```yaml
labels:
  dev.fpl.palisade.enable: "true"
  dev.fpl.palisade.domain: heimdall.fpl.dev
```

With `[docker]` enabled, Palisade reads matching containers from `docker ps`,
then uses `docker inspect` for labels and container port metadata. If a
container has exactly one private TCP port, Palisade infers it. Ambiguous or
missing ports are returned as per-container errors, and the container should set
`dev.fpl.palisade.port` or `dev.fpl.palisade.addr`.

```toml
[docker]
default_host = "127.0.0.1"
```

```bash
curl http://127.0.0.1:9443/docker/routes
```

Supported labels:

```text
dev.fpl.palisade.enable=true
dev.fpl.palisade.domain=heimdall.fpl.dev
dev.fpl.palisade.addr=127.0.0.1:3000   # full upstream override
dev.fpl.palisade.host=127.0.0.1
dev.fpl.palisade.port=3000             # port override
dev.fpl.palisade.path=/
dev.fpl.palisade.use_tls=false
dev.fpl.palisade.tls_domain_override=internal-name
```

## Route Upstreams

Existing single-upstream locations still work:

```toml
[[server.heimdall.location]]
path = "/"
addr = "127.0.0.1:3000"
use_tls = false
```

For HA-ready config, a location can declare multiple upstreams:

```toml
[[server.heimdall.location]]
path = "/"
use_tls = false

[[server.heimdall.location.upstream]]
name = "batty"
addr = "127.0.0.1:3000"
weight = 100
priority = 0

[[server.heimdall.location.upstream]]
name = "pris"
addr = "127.0.0.1:3001"
weight = 50
priority = 10
```

Palisade orders upstreams deterministically: lowest `priority`, then highest
`weight`, then config order. A location can add an active HTTP `health` probe
and `failover` pin list for health-gated standby and single-writer path pinning;
see [`docs/mcp-failover.md`](docs/mcp-failover.md). Without a health block the
first enabled upstream remains the deterministic route.
