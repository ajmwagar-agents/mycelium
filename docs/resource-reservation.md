# Resource reservation and reconciliation

Status: bounded contract on existing owners. No new daemon, timer, registry,
or paid-capacity path.

## What it composes

| Need | Existing owner reused |
|---|---|
| Resource vector, priority, local-first choice | `mycelium-service-lease::reservation` |
| Owner/epoch fencing and side-effect lock | `mycelium-service-lease::placement::Store` |
| Drain, checkpoint, VFS/Records flush, replica verification, lease withdrawal | `mycelium-service-lease::drain::Drain` |
| Restore/resume proof | `reservation::RestoreReceipt` bound to the drain scope and Theseus resume identity |
| Periodic reconciliation | `Ledger::reconcile` called by the existing Pulse action `system.reservation-reconcile` |
| Durable planner state | `$MYCELIUM_HOME/reservation.json` owned by `myceliumd` |
| Shell/Soil host projection | `mycelium reservation status|reconcile`; `wit/soil-reservation.wit` |
| Node health and free capacity observations | existing `HostHealth` / fleet observation path |
| Bob dynamic builders / Boat sandboxes / RunPod GPUs | `ElasticSupplier` with explicit authorization, spend and TTL bounds; RunPod stays `simulated` (zero spend) until budget approval |
| Incident persistence | existing Pulse or Unibus incident payloads |

## Placement rules

1. A node observation older than `Policy::max_observation_age_secs` is ignored.
2. A node already reserved for a higher priority is not offered for new work.
3. A fitting local node wins over a remote node. A fitting remote node wins
   over preempting a local workload, so migration is not used as an
   optimization.
4. Only a strictly higher-priority request may preempt. The victim must be
   `migratable` and must have been granted by this ledger. Live services and
   workloads the ledger does not own are never guessed at.
5. Node reservations fail closed with `NodeBusy` when a protected or
   non-migratable grant remains.

## Pulse, CLI, and Soil projection

Pulse owns the only timer. `system.reservation-reconcile` runs every five
minutes (jittered at startup) and records its actions in the normal Pulse run
history. It loads `$MYCELIUM_HOME/reservation.json`, calls
`Ledger::reconcile`, and atomically writes the next state. A missing file is an
empty ledger, not an error; an unknown schema fails closed rather than guessing.

The same function is exposed without a second scheduler:

```sh
mycelium reservation status [--json]
mycelium reservation reconcile --write [--json]
```

`wit/soil-reservation.wit` is the Soil-facing projection. It exports planning
and evidence-shaped decisions, not placement authority or provider secrets. A
Spore may render actions, but the daemon still owns the clock, the placement
epoch fence, and the drain gates.

## Migration evidence

`Migration` does not let a caller skip durability. It requires the underlying
`Drain` to reach `Phase::Shutdown`, which means admissions stopped, a
non-zero checkpoint was preserved, the Records outbox is empty, every dirty VFS
byte was flushed, independent replicas acknowledged the Records watermark, the
exact source lease was withdrawn, and shutdown was safe.

`RestoreReceipt` then accepts the target only if:

- the scope is the drain's exact `placement/<resource>/<owner>/<epoch>` scope;
- the restored checkpoint equals the preserved checkpoint;
- the target owner and a strictly newer target epoch match;
- the restored Records watermark is at least the flushed local watermark;
- the Theseus resume identity and receipt digest are present;
- the receipt is fresh.

## Elastic providers

Simulated providers are listed first and spend nothing. They are suitable for
qualifying a disposable workload before any paid capacity exists. RunPod is
modelled as an elastic provider for dry-run planning: `ProviderKind::Runpod`
with `simulated: true` yields zero spend and is the only RunPod form allowed
without a separately approved budget. A real Bob, Boat, or RunPod supplier is
eligible only when:

- `Authorization::verified` is true and the reference is non-empty;
- the requested TTL does not exceed `Authorization::max_ttl_secs`;
- `spent_units + unit_cost_units` does not exceed `max_spend_units`;
- the supplier has a free slot.

The ledger records spend only through `commit`; a blocked decision provisions
nothing. Scale-down is emitted once, only after zero active slots plus the
supplier's `scale_down_after_secs + hysteresis_secs`.

## Agora-one relief usage

For the current local gaming relief, the safe sequence is:

1. Feed fresh observations for `agora-one`, `pris`, `batty`, and other eligible
   nodes. Do not add Neo/FireTV nodes.
2. `reserve_node(agora-one, Critical, "gaming relief", ttl)` only after the
   ledger reports no protected or non-migratable managed grant remains.
3. For each returned evacuation task, run the existing drain on the source
   claim, verify VFS/Records replicas, withdraw the source lease, restore on the
   target, and present the restore receipt.
4. `complete_migration` advances the target epoch. The placement store fences
   the old source.
5. Run `reconcile` from the existing Pulse step to expire the node reservation
   and return `agora-one` when the TTL ends.

No step in this contract creates paid Boat/Bob/RunPod capacity. Real capacity
requires an already verified authorization, a non-empty budget reference, and a
bounded TTL; otherwise the plan stays blocked. RunPod scale-up must also stay
within the approved budget and TTL and must be released by the normal expiry and
hysteresis path.

## Qualification

`crates/mycelium-service-lease/tests/fleet_migration.rs` is an executable
qualification against the real APIs, not a second simulator. It covers:

- automatic local-first placement (`pris` local beats a roomier remote node);
- a disposable Theseus render workload evacuated from `pris` to `batty` so a
  Critical local-gaming reservation can take `pris`;
- a dirty-store refusal, then a clean checkpoint, scoped Records/VFS evidence,
  two independent replica domains, exact lease withdrawal, safe shutdown, and
  a restore receipt with the Theseus resume identity;
- target epoch advancement and a stale source epoch refused at the side-effect
  sink;
- simulated Boat scale-up with zero spend, expiry plus hysteresis, and one
  scale-down action;
- unverified paid Boat capacity blocked with zero spend, and LocalOnly affinity
  never borrowing a remote node.

The test runs on a fleet builder, not on the live gaming host:

```sh
fpl bob remote --host pris --back "" -- cargo test \
  -p mycelium-service-lease --test fleet_migration -- --nocapture
```

## Non-goals

- Distributed consensus. `placement::Store` is still a single-host
  authoritative transaction lock.
- A second scheduler or a second service registry.
- Automatic deletion of unowned scratch data.
- Preempting live gaming, interactive services, or workloads the ledger did not
  grant.
- Creating paid capacity without a verified authorization reference.

## Canonical Pulse executor

`myceliumd` discovers the canonical executor automatically without a manual
`migration_hook` in `$MYCELIUM_HOME/reservation.json`:

1. an explicit `migration_hook` (compatibility override), then
2. `MYCELIUM_RESERVATION_EXECUTOR`, then
3. `$MYCELIUM_HOME/bin/mycelium-reservation-executor`, then
4. a sibling of the running daemon binary, then
5. `/usr/local/libexec/mycelium/mycelium-reservation-executor`.

The canonical scripts are `scripts/mycelium-reservation-executor` and
`scripts/mycelium-reservation-node`. The executor reads a per-workload
descriptor from `$MYCELIUM_HOME/reservation-workloads/<workload>.json`, uses the
one `placement::Store` file for source/target epoch claims and fencing, runs
the node helper over SSH when needed, and records our verified VFS/Records
replication, exact-index restore, and stale-epoch fence receipt. Successful
receipts are stored in the same `reservation.json` state file keyed by
`workload:source:epoch`, so a successor daemon does not replay a completed
migration and a restart automatically picks up any still-draining grant.
