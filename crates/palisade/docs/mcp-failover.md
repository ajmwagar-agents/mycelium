# MCP origin failover in Palisade

Palisade owns the public `mcp.fpl.dev` failover contract without a second
loopback proxy. The first hop is the same TLS listener, auth policy, metrics, and
logging path used by every other route. MCP OAuth state remains owned by the
upstream gateway; Palisade only chooses an origin and pins stateful browser
paths to the primary so a standby can never become a second state writer.

## MCP route shape

The direct replacement for the Batty `mcp-origin-failover.mjs` hop is enabled
by the runtime `mcp_failover` feature flag and one location with two upstreams,
an active HTTP health probe, and pinned paths:

```toml
[features]
mcp_failover = true

[server.mcp]
domain = "mcp.fpl.dev"

[[server.mcp.location]]
path = "/"
use_tls = false

[[server.mcp.location.upstream]]
name = "primary"
addr = "100.80.85.86:18805"   # Agora One OAuth gateway
priority = 0
weight = 100

[[server.mcp.location.upstream]]
name = "standby"
addr = "100.108.9.93:8805"    # Studio read-only standby
priority = 10
weight = 100

[server.mcp.location.health]
path = "/health"
expected_status = 200
interval_ms = 2000
timeout_ms = 1500
compatibility_fields = ["service", "protocol"]

[server.mcp.location.health.require_json]
ok = true

[server.mcp.location.failover]
pin_paths = [
  "/authorize",
  "/oauth/callback",
  "/consent",
  "/token",
  "/register",
  "/revoke",
]
header = "x-fpl-mcp-failover"
```

The sample addresses are documented topology, not an instruction to change the
live file from CI. Production rollout is an owner-approved configuration change
and reload, followed by the checks below.

### Selection and health rules

- Upstreams are ordered by lowest numeric `priority`, then highest `weight`,
  then configuration order. `weight = 0` disables an entry.
- While a location has a `health` block, only upstreams whose probe currently
  matches `expected_status` (and every `require_json` field) are eligible.
- Ordinary traffic prefers a healthy upstream in the lowest-priority tier and
  uses a later tier only when the preferred tier is unhealthy. A TCP connect
  failure can advance to the next eligible candidate because no request bytes
  were sent. Once request bytes are sent, the request is never replayed.
- A pinned path matches exactly (`/token`) or by an explicit trailing-slash
  prefix (`/register/`). It may use only the lowest-priority tier. If no primary
  is healthy, Palisade returns the configured `unavailable_status` and
  `unavailable_body` (default `503` and
  `{"error":"primary_unavailable","detail":"stateful OAuth paths are pinned to the primary to avoid a second state writer"}`)
  and never dials the standby.
- `compatibility_fields` are extracted from the JSON health response. A
  fallback candidate must expose the same values as the primary tier's last
  observed schema; a missing or changed field excludes that candidate. The last
  known schema is retained across a failed primary probe so a primary outage
  does not silently bypass schema compatibility.
- Probes are bounded: connection, TLS handshake, headers, and up to 64 KiB of
  response body share `timeout_ms`. Redirects are not followed and failed
  responses are never logged with their bodies.
- When `header` is configured, inbound copies are stripped and the selected
  upstream label (`name`, or `primary` for priority 0) is added to both the
  upstream request and the response for canary evidence.

### Existing Vouch auth and scope denial

MCP OAuth/bearer authorization remains owned by the upstream MCP gateway when
no `auth` block is present. For browser-facing routes that use the existing
Palisade Vouch mode, keep the same Vouch contract rather than adding another
auth engine:

```toml
[server.mcp.location.auth]
type = "vouch"
vouch_url = "http://fpl-auth:4000/vouch?scope=mcp%3Awrite"
login_url = "https://sso.fpl.dev/login"
```

`vouch_url` carries the required scope to FPL Auth. A session without that
grant receives `403` from FPL Auth; Palisade treats that as unauthenticated
(redirecting to sign-in) and forwards nothing. A malformed or explicitly
negative `200` vouch response is also a denial. Palisade does not duplicate
FPL Auth's scope policy, and it never gives a Basic/mTLS/empty-identity request
Vouch identity headers.

## Cutover and rollback

1. Deploy a Palisade build containing this feature, then verify the candidate
   with synthetic tests before changing live routes.
2. Add the two direct upstreams, health block, and pin list above, replacing the
   `172.22.0.1:18005` `mcp-origin-failover` hop. Reload the live config through
   the existing private admin endpoint or coordinated restart.
3. Verify: `/health` reports the primary and `x-fpl-mcp-failover: primary`;
   ordinary `/mcp` traffic works; with the primary stopped, ordinary traffic
   moves to standby while `/token` returns `503 primary_unavailable` and standby
   does not become a state writer; restoring primary returns traffic to it.
4. Keep the Batty Node bridge installed but stopped during the observation
   window. Rollback is restoring the previous `mcp_agora` location pointing at
   `172.22.0.1:18005` and reloading Palisade.

No DNS, Cloudflare tunnel, OAuth state snapshot, or credential change is part of
this consolidation.

## Synthetic verification

`cargo test` covers the contract without real hosts: `tests/mcp_failover_tests.rs`
runs the real gateway on loopback with generated test certificates and `.test`
origins, proving primary service, Vouch denial for an ungranted scope, healthy
standby failover for ordinary paths, primary-only `503` for pinned paths, and
recovery. Unit tests cover selection, pin matching, missing compatibility
fields, Vouch positive/negative responses, and unauthenticated prefix aliasing.
