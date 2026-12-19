# Native Palisade ingress

Status: **first native Mycelium integration cut.** Palisade is built and
installed from the Mycelium workspace and can replace `mycelium-frontdoor` as
the host's `.myc` ingress without Docker or a separate Loam sidecar.

## Shape

```text
:443 socket -> mycelium-ingress https -> palisade 127.0.0.1:8443
                                                  |
                         fresh Mycelium service catalog + declared servers
                                                  |
                    local / overlay / Mycelium native iroh service proxy
```

- Palisade is a native binary in the Mycelium workspace (`crates/palisade`).
- `mycelium palisade install --write` installs it under `$MYCELIUM_HOME/bin`,
  writes `$MYCELIUM_HOME/palisade/config.toml`, reuses the local frontdoor
  CA/leaf certificate, and installs a native service:
  - Linux systemd: `mycelium-palisade.service`
  - Linux OpenRC/Alpine: `/etc/init.d/mycelium-palisade`
  - macOS: `dev.fpl.mycelium-palisade` LaunchAgent
- Palisade is the installer's default native ingress backend. The `--palisade`
  flag is still accepted explicitly; `--no-palisade` keeps the old
  `mycelium-frontdoor` lifecycle as the rollback path, and `install.sh` still
  builds both binaries.
- Installing Palisade stops and disables an existing `mycelium-frontdoor` unit,
  OpenRC service or LaunchAgent (`dev.fpl.mycelium-frontdoor`) before binding
  the loopback port. The old unit/script/plist is retained in a disabled or
  retired state for rollback.

## Service leases and names

Palisade reads the same authenticated catalog as the resolver and
`mycelium-frontdoor` (`mycelium node status --json` and
`mycelium services --json`) every 15 seconds. Discovery uses the shared
`fpl-resource-observation::ServiceCatalog` and
`mycelium_dns_policy::service_names::claimed_services` rules, so:

- only fresh application-owned leases claim names;
- a fresh lease name such as `mcp.myc` derives a route to that service kind;
- configured `[server.*]` routes still own their names and win over derived
  routes;
- stale, malformed, credentialed and remote-loopback endpoint hints are
  discarded.

Lease endpoint hostnames are resolved through the **existing Mycelium
resolver** (`$MYCELIUM_HOME/dns/active-settings.json`, usually
`127.0.0.1:5335`), not through a second DNS policy. Palisade does not publish
records; it only consumes that resolver. Every fresh replica is health-checked
before it enters the routing snapshot, using its declared `readyz`/`healthz`
path (or a bounded TCP handshake when none is published). Remote hostname
replicas are checked over both the direct DNS/overlay path and the native iroh
service-proxy path when `proxy.json` enables it. Healthy replicas stay ordered
local-first; an all-unhealthy logical service returns 503.

The generated config enables `mycelium_discovery_health_check = true` with a
500 ms probe timeout. Setting `mycelium_dns_server` explicitly overrides
resolver autodiscovery.

Derived routes are scoped to the exact claimed name: two services that share a
service kind but claim different `.myc` names do not bleed into one another's
replica pools. When an older `mycelium-frontdoor` `routes.json` exists, first
config generation migrates its socket upstreams, `service_kind` discovery
hints, and `require_client_cert` mTLS gates into Palisade `[server.*]`
locations so retiring frontdoor does not drop those routes or weaken them.

Feature flags remain explicit in the generated config:

```toml
[features]
mcp_failover = true
mycelium_service_discovery = true
mycelium_bin = "/home/user/.mycelium/bin/mycelium"
mycelium_service_refresh_secs = 15
# Included when ~/.mycelium/proxy.json marks the service proxy enabled:
mycelium_service_proxy = "socks5h://127.0.0.1:1080"
```

## Iroh routing

Two paths are supported without a hand-maintained route table:

1. **Overlay routes:** remote lease endpoints on the `iroh-tun` IPv6 overlay
   are dialed directly, using their advertised numeric address.
2. **Native iroh service proxy:** when `mycelium_service_proxy` is set (the
   installer picks it up from an enabled `myceliumd` `proxy.json`), remote
   lease endpoints that use a hostname (for example `http://batty.myc:4040`)
   are dialed through the local loopback SOCKS5 listener with the hostname
   intact. `myceliumd` resolves it from the mesh view and carries the stream
   over `mycelium/service/1`; local endpoints and numeric overlay addresses
   stay direct.

## Commands

```sh
mycelium palisade install --dry-run
mycelium palisade install --write --trust-cert
mycelium palisade status --json
mycelium palisade uninstall --write
```

The install keeps generated certificate material and existing config by
default. `--force-config` backs up and regenerates `config.toml` using the
current certificate paths and service proxy. Configuration reload is SIGHUP. The generated
config disables the Palisade admin listener so it cannot collide with an
existing 127.0.0.1:9443 service; enable it explicitly if a rollout controller
needs `/config/revision`.

## Rollback

`mycelium palisade uninstall --write` stops and removes the native service but
keeps `$MYCELIUM_HOME/palisade/config.toml` and the shared CA/certificate under
`$MYCELIUM_HOME/frontdoor`. Re-run `mycelium frontdoor install --write` (or
`./install.sh --no-palisade`) to restore the old frontdoor service; both bind
the same loopback ingress target, so do not run them on the same port at once.

## Still separate

The former frontdoor dashboard and token-metering surface have not been moved
into Palisade. `mycelium-frontdoor` remains in the workspace as the rollback
and feature-complete local dashboard option while Palisade takes over the
native ingress/lease/iroh routing role.
