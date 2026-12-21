# Release gossip, signing, and update checks

Mycelium ships its own releases through the peer mesh. A release is a
`ReleaseManifest` carrying version, channel, target triple, protocol version,
artifact size/digest, signer, and an Ed25519 signature over those fields. The
daemon admits a release only when the signer is authorized by
`MYCELIUM_RELEASE_KEYS`; the signature and artifact digest are verified again
before activation.

## What works today

- `mycelium update status` resolves the newest signed release for the local
target and configured channel (`MYCELIUM_UPDATE_CHANNEL`, `canary` by default)
and shows whether its artifact is cached.
- `mycelium update apply --write` verifies size and digest, stages the binary,
runs `_self-check`, updates every installed native copy (the managed daemon
binary in `$MYCELIUM_HOME/bin/mycelium` plus the CLI copy when distinct),
updates systemd/launchd, verifies that the daemon answering the control socket
is executing the new signed digest, and records `UpdateState`. A failed
activation restores all previous binaries and restarts the previous daemon
before reporting failure; `--path` explicitly narrows activation to one binary.
- `mycelium update policy` reads a declarative Soil config image (a directory
of `*.soil` files, default `$MYCELIUM_HOME/update-policy`, overridable with
`MYCELIUM_UPDATE_POLICY_IMAGE_DIR`) or the legacy `update-policy.json`; `update
auto-run` is the periodic entry point. Invalid config images fail closed.
- `mycelium update status --fleet` projects the gossiped
`mycelium_update.*` health metrics. Each peer row now includes `latest_version`
and `needs_update`, resolved against that peer's recorded target and channel.
- `mycelium doctor` compares the running binary and recorded update state with
the newest signed release for the local channel/target. It warns when an update
is available or the binary is a local/unrecorded build, and fails when the
latest manifest's signature is invalid.

Version selection is semantic-version based. Earlier code compared version
strings, so `0.2.14` sorted below `0.2.4`.

### Declarative Soil update policy

The real rollout policy is a declarative Soil config image, not a hand-written
JSON blob. A config image is a directory of regular `*.soil` files parsed as
data (never evaluated) with the single form `(update-policy ...)`; putting the
same form in one file is also accepted. See
[`docs/examples/update-policy.soil`](examples/update-policy.soil) for the
fleet policy.

```soil
(update-policy
  (:schema 1)
  (:enabled true)
  (:channel "canary")
  (:minimum-age "15m")
  (:rollout-window "30m")
  (:retry-backoff "1h")
  (:max-unavailable 1)
  (:evidence-max-age "10m")
  (:rollback-on-failure true)
  (:wave (:name "fpl") (:site "fpl") (:exclude ("pris")) (:soak "1h"))
  (:wave (:name "wagar-house") (:site "wagar-house") (:soak "1h")))
```

Install or replace the host's policy image:

```sh
mycelium update policy set docs/examples/update-policy.soil --write
mycelium update policy status --json
```

Policy rules:

- Waves are ordered and promoted serially. A later wave waits until every node
  in earlier waves reports fresh evidence (`last_seen` within
  `evidence-max-age`), is `active` on the exact signed candidate digest, and
  has completed that wave's `soak`.
- Digest matching is scoped to the candidate's release target. Peers on a
  different target cannot run the same signed artifact, so they must still be
  fresh, `active`, have an activation timestamp, and finish the wave soak, but
  their installed digest is not compared to the candidate. Peers with no
  target evidence fail closed unless their installed digest already matches the
  candidate.
- Within a wave, nodes are serialized by node id with `max-unavailable = 1`; a
  node waits for earlier-ranked nodes and will not overlap another activating
  node.
- `exclude` protects the recovery anchor (for example `pris` in the `fpl`
  wave). Unknown sites are `not-target`, not silently matched.
- Missing/stale evidence or a peer reporting failed activation halts the gate.
  `rollback-on-failure` must stay enabled for an automatic policy.
- The legacy `update-policy.json` remains readable when no config image exists;
  a config image takes precedence, and `enable`/`disable` refuse to overwrite
  one.

### What automatic updates refuse

`update auto-run` never steps a host back from a release it is actually running.
The floor is the version of the **verified running binary**, not the version in
`UpdateState`: if a local build replaced a released binary, the recorded version
is a claim about bytes that are no longer executing. Keeping it as a floor would
freeze the host as soon as the channel publishes anything below that recorded
version (observed on neo: recorded `0.2.26`, channel latest `0.2.9`, every cycle
logged `refusing automatic non-upgrade`).

So a host with a verified release refuses older candidates and logs
`refusing automatic non-upgrade`; a host running a local build installs the
channel's newest signed release with a note saying why; and a host that never
recorded a release still requires one manual `mycelium update apply --write`
bootstrap before an agent may replace its binary.

## Reporting

Use the fleet view for a per-host update report:

```sh
mycelium update status --fleet
mycelium update status --fleet --json
mycelium update report
mycelium update report --json
mycelium update report --fail-on-updates
```

`update report` summarizes the local binary and every gossiped peer:

```text
update report (channel=canary):
  local: 0.2.4 (update state), latest=0.2.4 target=aarch64-apple-darwin verdict=current
  hosts: 21 total, 5 current, 4 need update, 3 ahead, 9 unknown
  need update:
    fungos-edge-clean-01 0.1.37 -> 0.2.4
  unknown:
    fpl-beachhead-2 (release unrecorded)
  spores: no catalog (Spore updates use the store channel; no source configured)
```

The JSON shape is the stable contract for an updater Spore:

```json
{
  "channel": "canary",
  "local": {
    "version": "0.2.4",
    "source": "update state",
    "digest_matches": true,
    "latest_version": "0.2.4",
    "latest_target": "aarch64-apple-darwin",
    "verdict": "current"
  },
  "summary": {
    "total": 21,
    "current": 5,
    "update_available": 4,
    "ahead": 3,
    "unknown": 9
  },
  "hosts": [
    {
      "hostname": "fungos-edge-clean-01",
      "release_version": "0.1.37",
      "latest_version": "0.2.4",
      "verdict": "update-available",
      "needs_update": true
    }
  ],
  "spores": {
    "supported": false,
    "reason": "Spore updates use the store channel; no source configured"
  }
}
```

`--fail-on-updates` prints the report and exits non-zero when the local binary
or a peer has a known update available. Unrecorded hosts remain `unknown`
rather than causing a false failure.

## Updater Spore (planned)

An updater Spore should be a read-only renderer over the `update report --json`
contract, not an update authority. It can show fleet propagation, per-target
lag, staged/active state, and eventually Spore versions. Two prerequisites
remain: a signed Spore catalog (`soil-store`; see its `docs/spore-store.md`) and
a narrow Mycelium read capability exposed to Soil. Spore packages travel as
CIDs on the store channel and are not applied by `mycelium update`. Until then,
the CLI report is the supported surface and the JSON shape is the interface to
build against.

## Where an artifact comes from

A release now has a host-side source, not only a human running the installer:

```sh
mycelium update fetch --channel stable --write   # verify and stage
mycelium update apply --channel stable --write   # activate what is staged
```

`release-source.json` in the node's home names the base (a GitHub release URL or a
mirror) and the release keys this host accepts. The installer writes it for a
release install when a key is pinned with `--release-key` (or
`MYCELIUM_RELEASE_KEYS`); without a pinned key it is not written, because a
source that verifies nothing is worse than no source.

Each release publishes `release-manifests.json`: one signed manifest per target,
over the digest of the binary that will run. `update fetch` refuses a manifest
whose signature does not verify, or whose signer is not in the host's pinned
set, before it looks at any bytes. The archive's own checksum in
`release-metadata.json` is a transport check, not the trust anchor: it travels on
the same channel as the archive.

`update auto-run` calls the same fetch before it looks for a staged release, so a
member host that has never had an artifact seeded on it can still update. When no
source is configured it behaves exactly as before.

## Side-by-side workspace lanes

A launcher can run stable and canary builds beside each other without touching
the daemon's system binary or the stable install's state. The lane client uses
the same signed `release-manifests.json` contract but keeps separate profiles,
homes, caches, release generations, and `current`/`previous` pointers:

```sh
mycelium-workspace init --channel canary --base https://… --key <64-hex-key>
mycelium-workspace update --channel canary --write
mycelium-workspace test --channel canary
mycelium-workspace rollback --channel canary --write
```

Stable is read-only unless explicitly opted in. Promotion additionally requires
a passing canary test receipt and a stable-channel manifest, signed by the
release owner, that names the same binary digest. See
[workspace-release-lanes.md](workspace-release-lanes.md).

## Signing and notarization

Release signing is Ed25519 under the fleet authority. Publishing a release
requires `release.publish` authorization; a peer cannot promote its own build.
Artifacts are content-addressed and re-hashed at activation.

Apple code signing and notarization are not implemented by this repository.
The release pipeline must `codesign` and notarize the macOS binary before
publishing its manifest. `mycelium doctor` surfaces this on macOS with
`binary signature` (`codesign --verify`) and `binary notarization`
(`spctl --assess`) checks. A locally built binary is expected to warn on both.

## Known gaps

- Peers do not gossip their update channel yet; the fleet view uses the local
  channel.
- Policy gates serialize zones and nodes and wait for prior wave evidence, but
  cross-host rollout leases and signed per-wave receipts are still needed for a
  fully autonomous fleet-wide controller.
- A binary built outside the signed release path has no matching digest, so
  doctor reports its release as `unrecorded` rather than guessing.
- `--publish` now requires `--signing-key`, so a release cannot be published
  without the manifests a host verifies; the mirror still needs the key pinned at
  install time (`--release-key`).
- Spore distribution is a separate channel. `soil-store` builds the signed CID
  catalog and `soil-spore` defines the package; the host install capability
  (`soil:spore.install`) is still the gate before fetching or applying Spores
  from peers or a shared store. `mycelium update` never treats a Spore as a
  host binary.


## Release QEMU acceptance (required before publish/promotion)

Every `scripts/release.sh --publish` and `--mesh` run must pass a full-slice
QEMU acceptance gate before any asset is uploaded or promoted. The gate boots
the verified self-booting fungOS qcow2 under OVMF (no host kernel), receives the
candidate release archive over a throwaway SSH key, installs all components,
checks `mycelium _self-check`, guest services and reboot persistence, then
repeats a previous-release -> candidate upgrade on a second clean overlay.
Each scenario uses its own OVMF VARS copy and qcow2 overlay; the canonical image
is read-only.

Required release inputs:

```sh
export MYCELIUM_QEMU_IMAGE=/path/fungos-qemu-YYYYMMDD.qcow2
export MYCELIUM_QEMU_IMAGE_SHA256=<pinned sha256>
export MYCELIUM_QEMU_PREVIOUS=/path/mycelium-vPREV-x86_64-unknown-linux-musl.tar.gz
export MYCELIUM_QEMU_PREVIOUS_SHA256=<pinned sha256>
```

`scripts/release.sh --qemu-image ... --previous-release ...` are equivalents.
The canonical rnpx matrix v2 must also be supplied
(`MYCELIUM_QEMU_MATRIX` / `--qemu-matrix`): 38 dependency rows with receipts
bound to the candidate digest plus the required stages. A partial slice run is
recorded as `partial` with `promotion:false`; only a complete matrix with all
required stages and candidate-bound receipts may emit `promotion:true`.
The candidate archive digest is computed and pinned by the gate and recorded in
`dist/releases/vVERSION/qemu-acceptance/summary.json`; the summary is uploaded
with the release. A missing image, previous archive, VFS receipt, or a failed
stage refuses publish (no `--skip` switch for promotion).

Machine-readable stages are `pass|fail|blocked|not-run`; required stages include
image/candidate/previous verification, the resource lease, clean candidate boot,
install, self-check, services, reboot, the previous->candidate upgrade matrix,
and the VFS receipt. The report also records explicit blockers for the Bob
builder registry and for runner credentials (self-hosted KVM/qemu-nbd/sudo).

Resource use is bounded to one guest at a time under
`$XDG_CACHE_HOME/mycelium-qemu-acceptance.lock`, with a 2 GiB headroom check and
owner-load snapshot. Cleanup always tears down QEMU, qemu-nbd and mounts.

Fast PR smoke is the existing CI job `release-gate-smoke`: shell/wiring checks
only; it never claims boot acceptance. Full acceptance needs a self-hosted
Linux runner with KVM, qemu-nbd, passwordless sudo and the pinned image; the
GitHub-hosted runner is not sufficient and the gate reports that as a blocker.

**Native acceptance is separate.** macOS signing/notarization and Windows
packaging are not covered by this Linux guest gate; the summary reports
`native_platforms` as `not-run` rather than a false pass.
