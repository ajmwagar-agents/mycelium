# Soil reservation contract

`soil-reservation.wit` is the Soil-facing projection of the bounded planner in
`crates/mycelium-service-lease/src/reservation.rs`.

The host mapping is intentionally thin:

| WIT | Existing owner |
|---|---|
| `plan`, `commit`, `reserve-node`, `complete-migration` | `mycelium-service-lease::reservation` |
| `reconcile` | `system.reservation-reconcile` Pulse action and `mycelium reservation reconcile --write` |
| owner/epoch fence | `mycelium-service-lease::placement::Store` |
| checkpoint, Records watermark, VFS replicas, shutdown | `mycelium-service-lease::drain::Drain` |
| paid Bob/Boat capacity | `ElasticSupplier`; only a verified `Authorization` can be committed |

The package adds no scheduler, registry, credential path, or provider secret.
A Spore receives decisions and evidence, not placement authority.
