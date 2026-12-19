# Rollout and reload

Status: **cutover, 2026-11-24.** A configuration change must be something an
operator or a controller can apply, verify, and refuse.

## The primitive

Every applied configuration produces a **generation** and a **revision**:

```toml
GET /config/revision
{"revision":"8f3c…","generation":4,"path":"./config.toml"}
```

- `generation` counts applied configurations, starting at 0.
- `revision` is a SHA-256 over the effective configuration with object keys
  sorted, so two ingresses running the same policy report the same revision
  regardless of file order or map iteration order.

A reload rebuilds the **listener** as one value: server certificates, the trust
anchor and the client verifier move together. Changing the file alone is not
enough — the acceptor captured at startup would keep serving the old
certificates — so the gateway swaps its acceptor before accepting the next
connection, and refuses the reload if the new one cannot be built. The running
configuration stays.

## Three ways to apply a change

| Path | Use | Notes |
|---|---|---|
| `SIGHUP` | supervisors, operators, ansible | Reads the file, refuses a bad one, keeps serving |
| `POST /admin…/reload` | a controller that already wrote the file | Requires `admin.allow_mutation` |
| `PUT /config` | a controller pushing desired state | Requires `allow_mutation` + `allow_config_write`; parses before swapping, so a rejected body changes nothing |

All three go through the same manager, so all three bump the generation and wake
the listener. `PUT /config` is whole-file today: a controller takes the current
`GET /config`, applies its delta, and writes it back. A partial patch API is not
needed until a controller cannot read the file it is changing.

## Rollout contract

Mycelium owns the desired state (leases, site policy, which palisade is
authoritative for a name). Palisade owns the applied state. A rollout is:

1. **Write** the desired configuration to each ingress, or place the file and
   send `SIGHUP`.
2. **Reload** and read `/config/revision`.
3. **Converge** by polling until every ingress reports the revision the
   controller computed. `generation` tells you whether it reloaded at all;
   `revision` tells you whether it reloaded *into the right thing*.
4. **Back out** by writing the previous revision, which is still on disk as the
   last good file, or by re-applying the previous body.

Two rules the contract depends on:

- **Never change `listen_addr` as part of a rollout.** A listener address needs a
  rebind, which is not a reload; the process would keep serving the old address
  while reporting the new revision.
- **A revision mismatch is a failed rollout, not a warning.** Otherwise a
  controller that wrote nothing looks identical to one that rolled out.

## What is deliberately not here yet

- **Drain-aware reload.** Palisade already tracks upstream leases and can drain;
  a rollout should wait for in-flight streams before rebuilding. Today the swap
  is atomic but in-flight connections keep their old acceptor, which is correct
  for TLS and wrong for a certificate that must stop being served immediately.
- **Signed desired state.** The admin API trusts a bearer token. Mycelium should
  hand palisade a short-lived lease instead, so a rollout is an authority
  decision rather than a shared secret.
- **Staged rollout.** Canary one ingress, watch metrics, then the rest. The
  revision makes that checkable; nothing in palisade decides the order — that is
  mycelium's job.
