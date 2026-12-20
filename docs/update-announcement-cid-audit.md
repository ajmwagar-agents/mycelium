# Update announcement CID audit

Date: 2026-12-05

## Existing conventions

- `ReleaseManifest.artifact_digest` is SHA-256 hex. The updater, artifact store,
  `UpdateState`, and release source all treat that digest as the artifact key.
- SOIL/Spore package locks and `PublisherTrust` are SHA-256 based.
- `fungos-vfs::ContentId` is `blake3:<hex>`. Its raw CIDv1 spelling is multihash
  `0x1e` (BLAKE3) with codec `0x55` (raw), rendered as `ipfs://bafkr4i…`.
- There is no existing VFS path that treats a SHA-256 CID as canonical.

## Decision

Do not change the release manifest SHA-256 field or existing updater state.
That would invalidate already-published manifests and the Store/patch trust
roots. The signed update announcement adds the VFS identity alongside it:

- `artifact_blake3`: `blake3:<hex>`, accepted only after rehashing the bytes.
- `artifact_cid`: CIDv1 raw BLAKE3, `ipfs://bafkr4i…`, derived from the same
  digest.
- `release.artifact_digest`: unchanged SHA-256, still the activation gate.

The announcement is signed by the existing release key and carries a signed
fleet membership for the announcing gossip key. A daemon with
`MYCELIUM_FLEET_ID` set ignores signer-only legacy `Release` events for update
selection; hosts without a fleet identity retain the legacy path until they
migrate.

## Rollback and replay

- `sequence` is monotonic per `(fleet, channel, target, signer)`.
- An older sequence never replaces a newer one, even when re-gossiped by a
  different member.
- A later sequence may name a lower semantic version to authorize a rollback.
  Automatic activation still refuses downgrades (`automatic_upgrade_allowed`),
  so rollback remains an explicit operator action.
- The existing envelope sequence remains the fallback for legacy events.

## Not proven here

The in-process tests cover duplicate, reorder, offline catch-up, wrong fleet,
wrong peer membership, wrong signer, wrong CID, and artifact mismatch. Two
disposable QEMU peers doing an actual fetch/install/update, negative tests, and
an offline rejoin still need the QEMU owner and a marked disposable image.
