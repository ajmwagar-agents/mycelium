# Resource pressure, headroom and scratch leases

Status: recommendation (agora-one /tmp incident, 2026-12-11).
Tracking: `mycelium-infra-gbqp`.

This is a design note for the **existing** Pulse scheduler and the **existing**
fleet health surface. It deliberately adds no new daemon, timer, database, or
privileged agent. Everything below is either a system Pulse check inside
`myceliumd` or a projection of `HostHealth` that the dashboard and
`mycelium fleet top` already fetch.

## What happened

`agora-one` ran `/tmp` as a 16 GiB `tmpfs` with `usrquota`. Long-lived build and
VM scratch dirs accumulated there until `df -h /tmp` reported 100 % full
(8 KiB free), swap was 100 % used, and `Shmem` was 10 GiB. Because `tmpfs` pages
are memory, a full `/tmp` is also memory pressure: load average was ~16 and
`MemAvailable` had fallen to ~5.6 GiB. Relief required manual forensics
(inventory, liveness proof, archive, checksum, remove) rather than a tool.

The durable lesson: **tmpfs is RAM, not disk.** Build caches belong on a
persistent filesystem; `/tmp` needs an early warning and a way to reserve or
expire scratch space.

## Principles

1. **Measure the right thing.** `df` on a `tmpfs` is a memory signal. Report it
   next to `MemAvailable`, swap free, and PSI — not as "disk".
2. **Warn, never auto-delete.** A pressure check may recommend reclaim and name
   the largest candidates, but deletion stays an explicit, evidence-backed
   action.
3. **One scheduler.** Pulse already owns periodic system work (`SYSTEM_PULSES`
   / `SystemAction` in `crates/myceliumd/src/pulse.rs`). Reuse it.
4. **One health document.** `HostHealth` already gossips load, memory, disk,
   filesystems, PSI (`pressure_memory`) and top process; `mycelium fleet top`
   and the dashboard Fleet card already render it. Extend that, don't scrape
   again.
5. **Large builds never default to tmpfs.** Point `TMPDIR`/`CARGO_TARGET_DIR`
   at persistent storage before the build starts.

## 1. Headroom signal (reuse Pulse + fleet top)

Extend the existing `HostHealth` filesystem list (it already carries mount,
size, used) with a derived `headroom` verdict per mount, and surface it in
`mycelium fleet top` / dashboard Fleet:

- `ok` — `>= 15 %` and `>= 4 GiB` free
- `watch` — `< 15 %` or `< 4 GiB` free
- `critical` — `< 5 %` or `< 1 GiB` free

For `fstype == tmpfs` also attach `memory_backed: true` and report
`MemAvailable` + `SwapFree` so the UI says "memory, not disk". The dashboard's
existing pressure line (PSI `avg10`) is the corroborating signal.

A single **system Pulse** check, e.g. `SystemAction::ResourcePressure` on a
5-minute interval, evaluates local mounts and PSI and records a Pulse finding
when any mount is `watch`/`critical`. It writes a run result (Pulse already
keeps durable run history) and emits an activity event. It does **not** delete
anything. This is the Areweyet/Pulse answer to "will the next build fail?".

Optional single line for Areweyet-style status:

```
agora-one  /tmp tmpfs 8.2/16 GiB (51%)  mem avail 11 GiB  swap free 0.5 GiB  PSI mem some avg10=…  → ok
```

## 2. Scratch leases (advisory, no daemon)

The failure mode is not "someone used /tmp"; it is "a build created 3 GiB and
nobody knew whether it was still owned." Add a lightweight convention, enforced
by tooling and reviewed by agents, not by a new service:

- A large scratch dir may declare itself with
  `/tmp/.scratch/<lease-id>.json` (or under the persistent scratch root):

  ```json
  {
    "id": "fc6-showcase-20261208",
    "owner": "showcase-worker",
    "purpose": "fc6 test VMs (persistence + images)",
    "path": "/tmp/fc6-run",
    "reserved_bytes": 3435973836,
    "created_at": "2026-12-08T12:07:00Z",
    "expires_at": "2026-12-09T12:07:00Z"
  }
  ```

- The lease is **advisory**. Expiry makes the directory a reclaim *candidate*,
  never an automatic delete. Reclaim requires the same proof used in the
  incident: no open fd/cwd/exe/mmap, no mount or loop device, no socket holder,
  no process reference; archive valuable contents to persistent storage with a
  checksum; then remove.
- A lease that is still valid reserves headroom: the Pulse pressure check
  subtracts active `reserved_bytes` before declaring the mount critical, and
  names the owners to contact.
- No lease file means "unowned", which is a finding, not a licence to delete.

This keeps coordination in the existing agent/claim workflow (Marbles) instead
of inventing a second scheduler.

## 3. Defaults that prevent the next incident

- Set `TMPDIR`, `CARGO_TARGET_DIR`, and VM/image scratch to a persistent path
  (e.g. `~/.cache/agora-tmp` or `/var/tmp/<workload>`) for large builds.
  Several `/tmp` entries are already symlinks to
  `~/.cache/agora-tmp-relocated/...`; make that the default, not a rescue.
- Keep `/tmp` for sockets, small temp files, and short-lived test output.
- When a `/tmp` dir must be archived, write the archive to the persistent root
  and copy — do not create a second copy *on* tmpfs.

## 4. Acceptance

- `mycelium fleet top --json` exposes a per-mount `headroom` verdict and marks
  `tmpfs` as memory-backed.
- The dashboard Fleet card shows `watch`/`critical` mounts and PSI together.
- A system Pulse run records a `ResourcePressure` finding under pressure and is
  silent otherwise; run history is visible in the existing Pulse UI.
- No new daemon, timer, port, or credential path is introduced.
- A documented reclaim runbook (inventory → liveness proof → archive+checksum →
  remove → before/after receipt) is linked from the incident receipt.

## References

- `crates/myceliumd/src/pulse.rs` — `SYSTEM_PULSES`, `SystemAction`, `run_system`.
- `docs/fleet-top.md` — `HostHealth` fields (`pressure_memory`, disk, load).
- `docs/dashboard.md` — Pulse and Fleet sections.
- Incident receipt: `/var/tmp/tmpfs-reclaim-20261211/RECEIPT.md`.
