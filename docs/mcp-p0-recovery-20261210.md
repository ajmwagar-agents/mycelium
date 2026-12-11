# MCP P0 recovery — 2026-12-10

Status: restored and verified from outside the fleet with authenticated tools/call.
Session: `mcp-p0-restore` on agora-one.

## Root cause

The MCP OAuth gateway and backend were alive, but the native Theseus ACP origin
was not. Every agent tool (`agents_list`, `agents_get`, `agents_status`,
`agents_create`) calls `session/list` on each declared ACP origin. The harness
implementation of `server/turn-latest` in `singularity/harness/server.soil`
folds the turn records with a superlinear `assoc`/`append` algorithm. Measured
on the live records store:

| turns scanned | result | wall time | peak RSS |
|---:|---:|---:|---:|
| 20 | 20 conversations | 0.83 s | 48 MB |
| 50 | 50 | 0.30 s | 105 MB |
| 100 | 100 | 0.88 s | 305 MB |
| 195 (all) | 195 | 21.7 s | 10.2 GB |

The installed `theseus-serve` binary was also built before the Soil records
pagination fix, so it scanned 4096 records past the cursor (including multi-MB
event records) before filtering to `theseus:turns`. That turned each
`session/list` into an ~8.5 GB allocation. The kernel OOM killer restarted
`theseus-native.service` 76 times; the memory pressure also caused collateral
tunnel/service failures.

This was not an inference, Palisade, OAuth-token, VFS, Marbles, or provider
failure. VFS search/get, Marbles list/get, provider discovery, and OAuth
`tools/call` all worked while the native origin was OOMing.

## Repair

- `singularity/harness/server.soil`: bound the ACP `session/list` turn page to
  100 while keeping all 69 Director lanes. Full transcripts still use
  `session/transcript` with an explicit session id. This is the immediate
  containment; a linear roster fold is the follow-up.
- Rebuilt `soil-serve` from the current Soil source (includes the records
  pagination fix) and installed it as
  `~/.local/share/soil/bin/theseus-serve`; previous binary backed up as
  `theseus-serve.bak-p0-*`.
- Restarted `theseus-native.service`, `fpl-mcp-backend.service`, and
  `fpl-mcp-oauth.service`. Post-repair `session/list` is 0.9 s / 312 MB peak;
  the service reports 0 restarts.

## Verification

Public route: `https://mcp.fpl.dev/mcp` with an authenticated OAuth token.
Every check below was a real `tools/call`, not `/health`:

| Check | Result |
|---|---|
| `initialize` / `tools/list` | 62 tools, server `mycelium-mcp` 0.1.0 |
| `providers_list` | `ffmpeg`, `native-agents` |
| `tasks_list` | records lineage, task `shared-infra-untr` |
| `tasks_get` | task + revision returned |
| `vfs_search` | `mu` matches in `artifacts/...` |
| `vfs_get` image | `image/png`, 7230 bytes, PNG magic verified |
| `agents_list` | fleet + native theseus origins available; studio unavailable |
| `directors_inspect` | native `director:mycelium-program` view + record |
| `agents_create` + worker | DeepSeek V4.1 Flash worker called a real shell tool; transcript contains `pwd` and git SHA output |

Canary worker transcript:

```text
user:  Use a real shell tool to run pwd && git ... rev-parse --short HEAD ...
tool:  /home/ajmwagar/src
       4730fb7
assistant: MCP-P0-TOOL-PROOF /home/ajmwagar/src
           MCP-P0-TOOL-PROOF 4730fb7
```

## Recurrence prevention

- `scripts/mcp-health-probe.mjs`: authenticated end-to-end probe covering
  initialize, tools/list, providers, Marbles, VFS search, agent roster, and a
  binary VFS image returned as MCP `image` content. It writes a sanitized JSONL
  receipt and never prints the bearer token.
- `scripts/mcp-health-watchdog.sh`: runs the probe, writes sanitized alerts,
  refuses restart on auth failures, and performs bounded local recovery
  (60 s doubling to 900 s) only after the backoff window. It checks the backend,
  OAuth gateway, and native ACP origin before restarting a unit.
- `fpl-mcp-health.timer` (user systemd) runs the watchdog every 2 minutes.
- Pulse user pulse `mcp-health` runs the probe-only mode every 5 minutes, so run
  history is visible in the Mycelium dashboard.
- Swiss Watch: `~/swiss-watch/bin/mcp-health.sh` records the authenticated probe
  as a PASS/FAIL artifact. Latest run:
  `~/swiss-watch/artifacts/mcp-health-20261211T012124Z-25538`.
- Independent recovery route (no Cloudflare/Palisade, no inference):
  `https://agora-one.tail5ba253.ts.net:8449/mcp` via `tailscale serve` to the
  existing OAuth gateway on `127.0.0.1:18805`. The same OAuth bearer token and
  backend are used; this is not a second control plane.

## Remaining blockers

- `theseus-studio` (`100.108.9.93:7920`) is offline, so Studio coverage and the
  declared standby origin remain unavailable. The public failover standby health
  probe also times out.
- `cloudflared-fpl-ingress.service` reports `Unauthorized: Invalid tunnel
  secret`; the currently working `mcp.fpl.dev` path is served by the other
  existing cloudflared connector. Its token must be rotated rather than guessed.
- `shroud-route-transport` cannot reach Palisade `134.209.208.195:22`; the
  public path did not depend on it for this recovery.
- `areweyet.fpl.dev` returns Cloudflare `404 route not found`; no Areweyet
  source/route is present on agora-one to integrate.
- No approved Unibus MCP-health route/publisher exists; the watchdog writes
  sanitized journald alerts and JSONL receipts instead of inventing a route.
- The 100-turn ACP roster bound is containment. Restoring the full 233-turn
  roster requires replacing the harness fold with a linear implementation and
  testing it under a memory cgroup before raising the bound.
