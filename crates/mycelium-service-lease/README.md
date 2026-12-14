# mycelium-service-lease

Publishes owner-scoped application service leases into the catalog `myceliumd`
reads, and now carries the bounded placement-claim primitive used by the Swiss
Watch fleet-recovery lane.

## Placement claims

`placement::Store` stores one placement observation per resource in the same
`application-services.json` catalog as service leases. It does **not** create a
second registry.

```rust
let store = placement::Store::new(home, verified_node_id);
let claim = placement::Claim {
    resource: "worker/one".into(),
    owner: verified_owner_from_fpl_auth.into(),
    epoch: 7,
    endpoint: "iroh://worker-one".into(),
    ttl_secs: 60,
};
store.claim(&claim)?;
store.check("worker/one", owner, 7)?;
store.with_current_claim("worker/one", owner, 7, || {
    // checkpoint pointer + committed side effect while the authority lock is held
    Ok(())
})?;
```

Semantics:

- the caller supplies the owner from verified FPL Auth/Mycelium identity; this
  crate never invents or elevates an identity;
- `epoch` must increase; a stale owner/epoch is refused;
- a live claim held by another owner is refused (`AlreadyExists`);
- expiry and revocation fail closed;
- a same-owner/same-epoch retry is idempotent while the claim is live;
- the withdrawn observation retains its epoch so an old worker cannot reclaim it;
- `with_current_claim` checks the exact owner/epoch under the authority lock and
  runs the checkpoint/commit closure before releasing it;
- a locked/unavailable authority returns an error rather than writing a lost
  update.

This is a **single-host authoritative transaction lock** over the existing
Mycelium owner-lease file. It is not distributed consensus and must not be
described as distributed CAS. A deployment that needs multi-host atomicity still
requires the Loam/Mycelium placement-epoch service (`mycelium-uasn`/`mycelium-xqfh`).

## Tests

```sh
cargo test -p mycelium-service-lease --lib
```

The test suite covers concurrent claims, stale-owner fencing at the side-effect
sink, expiry, revocation, idempotent crash retry, and the existing service-lease
publication/withdrawal contracts.

## Bounded resource reservation

`reservation` composes the placement claim and drain contracts into a
reservation/reconciliation policy. It adds no daemon, timer, database, or
second scheduler.

- `ResourceVector` is a checked CPU/memory/disk/accelerator vector. Overflow
  and negative free space are rejected or treated as full.
- `Priority` is ordered `Disposable < Batch < Standard < Interactive <
  Critical`. Only a strictly higher-priority request may preempt, and only a
  `migratable` grant owned by this ledger. Workloads the ledger did not grant
  are never touched.
- `plan` is local-first: a nearby node that already fits wins. A remote node
  that fits is preferred over preempting a local workload. Stale node
  observations are ignored.
- `reserve_node` is how a node is taken for a higher-priority workload (for
  example live gaming). It returns evacuation tasks for lower-priority
  migratable grants and fails closed with `NodeBusy` if any protected,
  non-migratable workload remains.
- `Migration` wraps `drain::Drain`. A restore receipt is accepted only after a
  complete drain and only when the checkpoint digest, VFS/Records scope,
  target owner/epoch, Records watermark, freshness, and Theseus resume identity
  match. Dirty VFS state cannot pass the drain flush gate.
- `Ledger::reconcile` is the bounded Pulse step. It expires grants, starts
  drains for reservations whose node was taken, returns reserved nodes to
  placement, and scales elastic providers down only after the supplier TTL
  plus hysteresis with zero active slots.
- `ElasticSupplier` models Bob dynamic builders and Boat sandboxes. Simulated
  capacity spends nothing and is preferred. Paid capacity is planned and
  committed only with a verified authorization reference, a spend limit, a TTL
  limit, and a free slot. An unverified or exhausted supplier returns a blocked
  decision; it never provisions.

The ledger is a planner, not a distributed scheduler. It relies on
`placement::Store` for single-host authoritative epoch fencing and on the
caller to feed fresh `Node` observations from the existing fleet-health path.

`myceliumd` persists the planner in `$MYCELIUM_HOME/reservation.json` and calls
`reconcile` from the existing `system.reservation-reconcile` Pulse action. The
same step is available as `mycelium reservation reconcile --write`. The Soil
projection is `wit/soil-reservation.wit`; it exports decisions and evidence, not
placement authority or provider secrets.

`tests/fleet_migration.rs` qualifies local-first placement, a dirty
Theseus/Pris/Batty migration, Records/VFS scoped evidence, epoch fencing, and
simulated Boat scale-up/down against the real `Store` and `Drain` APIs. It
never calls a paid provider.
