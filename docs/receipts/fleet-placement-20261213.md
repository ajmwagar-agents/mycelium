# Fleet placement fence: Pulse integration and qualification

**Date:** 2026-12-14 UTC
**Branch:** `feat/fleet-placement-fence`
**Base commit:** `a181c7d` (bounded reservation/reconciliation)
**Implementation commit:** `b6bc731` (Pulse/RPC/CLI/WIT + qualification)
**Execution node:** `pris` (fleet builder via `fpl bob remote --host pris`)
**Production rollout:** none

## Delivered

- `system.reservation-reconcile` reuses the existing Pulse scheduler (5-minute
  interval, jittered startup) and records actions in ordinary Pulse run history.
- `myceliumd` persists the planner atomically at
  `$MYCELIUM_HOME/reservation.json`; missing state is empty, a foreign schema
  fails closed.
- `mycelium reservation status|reconcile --write` and the matching RPC calls
  expose the same function to shell and Soil hosts.
- `wit/soil-reservation.wit` is the Soil-facing projection. It carries decisions
  and evidence, not placement authority or provider credentials.
- `crates/mycelium-service-lease/tests/fleet_migration.rs` uses the real
  `placement::Store` and `drain::Drain` APIs.

## Qualification receipt

Command (run on `pris`, not on `agora-one`):

```sh
fpl bob remote --host pris --back "" -- cargo test \
  -p mycelium-service-lease --test fleet_migration -- --nocapture
```

Actual output:

```json
{"agora_touched":false,"checkpoint":"0707070707070707070707070707070707070707070707070707070707070707","dirty_store_refused":true,"execution_node":"pris","independent_replica_domains":["batty-local","boat-object"],"local_first":true,"neo_or_firetv":false,"owner":"avery@fpl.dev","paid_boat":{"reason":"unauthorized_elastic","spent_units":0,"verdict":"blocked"},"paid_provisioning":false,"records_watermark":42,"reservation_priority":"critical","reserved_node":"pris","schema":"mycelium.fleet-placement-qualification/1","scoped_vfs_records_verified":true,"simulated_boat":{"scaled_down":true,"spent_units":0,"supplier":"boat-sim"},"source":"pris","source_epoch":1,"source_lease_withdrawn":true,"stale_epoch_fenced":true,"target":"batty","target_epoch":2,"verdict":"pass","workload":"theseus-render"}
```

The workload name, owners, epochs, checkpoint digest, two replica domains, and
Records watermark are qualification fixtures. No production placement file,
Theseus run, live game, or provider was touched.

## Test matrix

| Command | Result |
|---|---|
| `cargo test -p mycelium-service-lease --lib` | 49 passed |
| `cargo test -p mycelium-service-lease --test fleet_migration -- --nocapture` | 1 passed; receipt above |
| `cargo test -p myceliumd --lib` | 161 passed, 2 ignored (existing QEMU reboot test) |
| `cargo test -p myceliumd --lib reservation` | 3 passed |
| `cargo test -p myceliumd --lib pulse::tests` | 7 passed |
| `cargo check -p mycelium-cli` | passed; only pre-existing warnings |

## Boundaries preserved

- No paid Boat/Bob provisioning. Unverified paid capacity is blocked with
  `spend_units = 0`.
- No production restart, scale, drain, migration, or rollout.
- No Agora load. The live-gaming host was not contacted.
- No Neo/FireTV node was added or used.
- The source epoch is withdrawn and the target epoch is fenced before completion;
  a stale epoch's side-effect closure is never invoked.
