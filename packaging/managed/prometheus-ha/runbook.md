# Prometheus for Soil metrics

Upstream Prometheus, pinned and verified, running as a user service on one node.
It scrapes `soil:metrics` endpoints discovered from existing Mycelium service
leases, stores samples in a persistent local TSDB, and answers the ordinary
Prometheus query API on **loopback only**.

This is the managed-install half of the metrics contract. The other half is the
host-owned registry: a Spore writes `soil:metrics`, the Loam gateway renders
`/metrics`, and Prometheus is one scraper of that endpoint. No Spore learns a
port, a path or a scrape credential.

## What it installs

| Path | What |
|---|---|
| `~/.mycelium/managed/prometheus-ha/data/` | the TSDB; kept on uninstall |
| `~/.mycelium/managed/prometheus-ha/prometheus.yml` | scrape config |
| `~/.mycelium/managed/prometheus-ha/targets/soil.json` | file_sd targets from fresh leases |
| `~/.mycelium/managed/prometheus-ha/discover.sh` | lease → file_sd projection |
| `~/.mycelium/managed/prometheus-ha/run.sh` | discovery loop + Prometheus foreground process |
| `~/.mycelium/managed/prometheus-ha/bin/prometheus` | pinned upstream binary, when not already on PATH |
| `~/.config/systemd/user/mycelium-prometheus.service` | Linux user service |
| `~/Library/LaunchAgents/dev.fpl.prometheus.plist` | macOS user agent |

The listener is `127.0.0.1:9090` by default. `PROMETHEUS_LISTEN` can change the
port, but the recipe refuses a non-loopback address. Public or cross-node access
belongs to the existing authorized ingress/frontdoor, not to this listener.

## Before you run it

- 2 GiB free for the binary, download and first TSDB blocks.
- `curl`, `tar`, and `sha256sum` (or `shasum`).
- `mycelium-lease` on `PATH` for discovery. A host without it still runs, but the
  target list stays empty until leases can be read.
- A Spore that declares `"soil:metrics"` in `[grants]`. Its Loam gateway must
  expose `/metrics` on a lease endpoint (the current host gateway does; the
  daemon/CLI launch path for `wasi:http` Spores is the remaining gap named
  below).

## Install and verify

```sh
mycelium managed plan prometheus-ha
mycelium managed apply prometheus-ha --write
mycelium managed verify prometheus-ha

curl -sS http://127.0.0.1:9090/-/healthy
curl -sS --get --data-urlencode 'query=up' http://127.0.0.1:9090/api/v1/query
```

The catalogue entry must be signed by a release key before a host will apply it;
the manifest intentionally ships with an empty signer/signature. The scripts can
still be reviewed and run directly from a checkout.

## Discovery

`discover.sh` asks the existing lease catalogue:

```sh
mycelium-lease list --tag soil:metrics
```

Every fresh lease that holds `soil:metrics` contributes its first HTTP(S)
endpoint, with `__metrics_path__=/metrics`. It is a projection, not a second
registry: no lease, no target. The loop refreshes every 30 s and Prometheus
re-reads the file every 30 s. `MYCELIUM_LEASE_PATH` points discovery at a
scratch lease file, which is how the qualification test avoids touching the
live catalogue.

## Query examples

```promql
# scrape health
up{job="soil-metrics"}

# request rate from a Soil counter
sum by (spore) (rate(metrics_qual_requests_total[1m]))

# p95 from a Soil histogram
histogram_quantile(0.95, sum by (le, spore) (rate(metrics_qual_request_seconds_bucket[5m])))
```

## Failures and what they mean

| Symptom | Meaning |
|---|---|
| service active, `up` empty | no fresh `soil:metrics` lease, or the lease endpoint is not dialable from this host |
| `up 0` | the lease is fresh but the endpoint refused or timed out; check the Spore's gateway |
| 404 on `/metrics` | the Spore was not granted `soil:metrics`, or the endpoint is not the host gateway |
| query API reachable off-host | do not do this; set `PROMETHEUS_LISTEN` back to loopback or use authorized ingress |
| TSDB full | lower `PROMETHEUS_RETENTION`, or move `data/` to a larger disk |

## Undo

```sh
mycelium managed uninstall prometheus-ha --write
```

The service, generated config and discovered targets are removed. The TSDB under
`data/` is kept; delete it explicitly if that history is no longer wanted.

## Not in this first cut

- No writable TSDB or per-sample CRDT writes on VFS. A future stateless
  PromQL/remote-read path with immutable compressed VFS segments is a separate
  feasibility, not this recipe.
- No logs or tracing. Those are ordered successors on the observability epic.
- No new scheduler or parallel registry: discovery is the existing service
  lease catalogue, and alerting stays on Unibus/Pulse.

## Production `prom.fpl.dev`

This recipe's default listener is loopback and is a preview. Existing production
at `prom.fpl.dev` is adopted in place, with persistent data preserved; see
`production/README.md` for the exact Palisade ACL, backend bind, retention,
lease renewal unit and rollback. Do not repoint `prom.fpl.dev` at the preview.
