# Runtime feature flags

Palisade keeps new ingress roles behind an explicit top-level `[features]`
table. The flags are part of the reloadable configuration, so a rollout can
enable a capability on one candidate, verify it, and then roll it out to the
live listener. Both flags default to `false`; an existing configuration keeps
its previous single-upstream, static-address behavior until it opts in.

```toml
[features]
# Health-gated multi-upstream failover, path pinning, and origin evidence.
mcp_failover = true

# Resolve locations that declare `service_kind` from fresh Mycelium service
# leases instead of only static `addr`/`upstream` entries.
mycelium_service_discovery = true
mycelium_bin = "/home/ajmwagar/.mycelium/bin/mycelium"
mycelium_service_refresh_secs = 15
```

`GET /admin/capabilities` and `GET /config/summary` report the effective flags.
`GET /config/revision` changes when a flag is toggled, so an operator can prove
the candidate and live listener converged on the same policy.

## `mcp_failover`

When enabled, a location may declare `[[location.upstream]]` entries with
`priority` and `weight`, a `[location.health]` probe, and a
`[location.failover]` policy. Stateful OAuth paths are pinned to the lowest
priority tier and fail closed when that tier is unhealthy instead of writing to
a standby. When disabled, Palisade uses the first static upstream and ignores
the health/failover policy.

See [MCP origin failover](mcp-failover.md) for the full route shape, pin rules,
compatibility fields, and cutover checks.

## `mycelium_service_discovery`

When enabled, a location may omit static upstreams and declare a
`service_kind`; Palisade polls `mycelium node status --json` and
`mycelium services --json` on `mycelium_service_refresh_secs` (clamped to
1–3600 seconds) and appends the fresh HTTP/HTTPS leases of that kind as
upstream candidates. Local-node endpoints sort first, remote loopback hints are
discarded, and only `http`/`https` endpoints without userinfo are accepted;
numeric addresses are used directly and hostname endpoints resolve through the
host resolver with a bounded two-second timeout. Stale observations, non-HTTP
schemes, and credentialed URLs are ignored. A failed or malformed poll clears
the discovered set rather than retaining stale routes.

Fresh observation `names` also form a derived host table: when no configured
`[server.*]` owns a request host, a catalog name such as `mcp.myc` routes to its
claimed service kind automatically, matching the local frontdoor's derived route
behavior. Configured servers always win over derived names.

This is the migration path that removes `mycelium-frontdoor` from the MCP edge
role: one Palisade listener owns TLS, Host/path policy, Vouch or pass-through
Authorization, service discovery, metrics, and failover. A route that forwards
an OAuth bearer token to a discovered MCP gateway simply omits `auth` and uses
`service_kind = "mcp"`; Palisade forwards the caller header unchanged.

```toml
[server.mcp_myc]
domain = "mcp.myc"

[[server.mcp_myc.location]]
path = "/"
service_kind = "mcp"
strip_path = false

[[server.mcp_myc.location.upstream]]
name = "local-static"
addr = "127.0.0.1:18805"
priority = 0

[server.mcp_myc.location.failover]
header = "x-fpl-mcp-origin"
```

`discovery_priority` on a location controls which tier discovered candidates
join. It defaults to `0` for discovery-only routes; set it to a higher number
when a configured local upstream should be preferred and anycast peers should
serve as fallback. Static upstreams keep their configured priorities.

If `mycelium_service_discovery` is off, a location with no static upstream is
not routable (Palisade returns `404`, not a panic); a location with static
upstreams continues to use only those static addresses even when it carries a
`service_kind`.

## `mycelium_service_proxy`

Optional loopback SOCKS5 endpoint used by remote discovered hostname endpoints.
It is the native `myceliumd` service proxy (`mycelium/service/1` over iroh),
not a kernel route requirement. Numeric overlay endpoints and local candidates
continue to dial directly. Credentials in the proxy URL are rejected.

```toml
[features]
mycelium_service_proxy = "socks5h://127.0.0.1:1080"
```

`mycelium palisade install` includes this line when
`$MYCELIUM_HOME/proxy.json` is enabled and loopback-bound.

## Discovery replica health and DNS

When `mycelium_discovery_health_check = true`, `mycelium_service_discovery`
probes every replica and path in the fresh lease catalog concurrently before
admitting it to the routing snapshot. A replica's `readyz` (or `healthz`) path
is probed with a bounded HTTP request; leases without a probe path fall back to
a bounded TCP/SOCKS handshake. Remote hostname endpoints are checked over both
the direct resolved path and the configured Mycelium SOCKS/iroh proxy path.
Unhealthy replicas are dropped for that refresh, healthy replicas remain
ordered local-first, and an all-unhealthy logical service returns 503 rather
than silently routing to a dead origin.

```toml
[features]
mycelium_dns_server = "127.0.0.1:5335"
mycelium_discovery_health_check = true
mycelium_discovery_health_timeout_ms = 500
```

`mycelium_dns_server` is optional: when omitted, Palisade reads the existing
resolver listener from `$MYCELIUM_HOME/dns/active-settings.json` (beside
`mycelium_bin`). Palisade does not define DNS records or policy; it only uses
the already-running Mycelium resolver to resolve lease endpoint names.
