# ADR-2026-12-06: bounded test-only first-boot enrollment

Status: **accepted for a QEMU test-only adapter; no production enrollment or cutover**

Marbles: `mycelium-skww` (parent `mycelium-7d68`; coordinates
`shared-infra-4n9` and image worker `muse-install-test`). Follow-ups:
`mycelium-jqnr` (PXE signed chain + authenticated claim delivery),
`mycelium-pimm` (Boat/Shroud adapters), `mycelium-dkg8` (Linux simulated
mobile device contract).

## Context

Founder request: one provisioning architecture for bootable QEMU, PXE/iPXE,
Boat.dev, Shroud VMs and Linux simulated mobile devices. The first boot must
create a unique device identity from a short-lived single-use credential carried
by a trusted provisioning channel. No credentials may be baked into images or
kernel arguments, and the design must not introduce a parallel control plane.

The existing Mycelium enrollment path already has the right authority boundary:

| Existing piece | Evidence | Consequence |
| --- | --- | --- |
| Peer identity is a locally generated Ed25519 key and CSR; the authority signs the CSR | `crates/mycelium-cli/src/setup.rs` `setup_peer`; `crates/mycelium-cli/src/enroll.rs` `sign_csr` | The guest never receives an authority private key or a pre-generated device key. |
| Peer enrollment is a one-use, expiring invitation with name, site, peers and optional roles | `crates/mycelium-cli/src/invite.rs`; `crates/mycelium-cli/src/oidc_gateway.rs` `redeem_invite` | Replay is already rejected server-side after consumption or expiry. |
| `mycelium setup --claim-file` consumes an owner-only claim and starts the managed system service | `crates/mycelium-cli/src/setup.rs`; `fungOS/base/interfaces.md`; `fungOS/qemu/FIRST_BOOT.md` | We can reuse the existing enrollment interface instead of inventing another CA or identity registry. |
| Packaged and Iroh paths refuse to replace an existing peer identity | `crates/mycelium-cli/src/packaged.rs:213`; `crates/mycelium-cli/src/setup.rs:212`; `crates/mycelium-cli/src/oidc_gateway.rs:711,748` | Re-enrollment is not the repair path for an enrolled machine. |
| The general OIDC gateway is SSH-certificate-only; it has no enrollment CA | `crates/mycelium-cli/src/oidc_gateway.rs:130`; `docs/access-control.md` | Browser OIDC approval is not a peer-enrollment path today. |
| Portable fleet identity has signed membership/endpoint/revocation records but is not wired into the daemon | `crates/mycelium-peer-protocol/src/identity.rs`; `docs/fleet-identity.md` | It cannot be used as a production peer-revocation path yet. |
| Geode is an owner-local secret store, not a device identity authority | `docs/geode.md`; `docs/geoded.md` | Geode must not become a second identity root. |
| Shroud's controller runtime identity is a one-way door fixed before first boot | Marbles `shared-infra-d6w` | A provisioning adapter must not mutate it. |

The gaps are equally concrete:

- There is no per-peer certificate revocation or CRL in the current mesh CA
  path. Revocation, rotation and generation floors are tracked by
  `mycelium-pdnh`.
- The legacy QEMU claim disk is one-use by server state, but it is not bound to a
  VM instance, does not pin the issuer CA, does not verify a claim digest, and
  has no explicit partial-cleanup/revocation receipt. A copied disk can be the
  first to redeem the claim.
- The current PXE artifact chain is integrity-pinned by SHA-256 but is not a
  signed boot chain and has no authenticated claim-delivery endpoint. A MAC
  address is not authorization.
- Boat and Shroud have execution backends, but no first-boot enrollment
  contract. Boat can write a per-run environment file; Shroud has a prepared-VM
  seed/volume path. Neither should receive a credential baked into an image.

## Decision

Implement a **bounded QEMU test-only first-boot adapter** that reuses the existing
Mycelium peer invitation and `mycelium setup` interface. Do not add a CA, IdP,
invitation store, identity registry, or second orchestrator.

The adapter adds only the properties the generic claim-file interface cannot
express by itself:

1. **Trusted carrier.** The only claim carrier is a read-only VirtIO envelope
   labelled `FUNGOS_CLAIM`, mounted `ro,nodev,nosuid,noexec`. The claim never
   appears in the image, kernel arguments, TFTP, iPXE, an environment variable,
   or a journal line.
2. **Instance binding.** The envelope carries a virtual-platform instance id.
   The guest reads QEMU fw_cfg
   (`/sys/firmware/qemu_fw_cfg/by_name/opt/fungos/instance-id/raw`) or the SMBIOS
   product UUID (`-uuid`). A different instance refuses the envelope before the
   claim is staged. This rejects the ordinary clone/copied-disk case; it does not
   claim to defeat an attacker who also clones the hypervisor's UUID.
3. **Pinned issuer and authority, verified before transmission.** The envelope
   carries the public authority `ca.pem` and its `CA_SHA256`. The guest verifies
   that pin locally, then performs a preflight `GET /v1/enrollment/ca` against
   the exact `AUTHORITY` and verifies the returned CA against the same pin
   **before** `mycelium setup` transmits the claim or CSR. The claim's embedded
   endpoint, name and kind are also checked first. After enrollment the
   installed `pki/ca.pem` is checked again as defense in depth.
   The invitation carries a blackhole seed so the service can become locally
   ready without joining the fleet; real `PEERS` are written only after the CA
   pin is verified.
4. **Digest and expiry.** `CLAIM_SHA256` binds the staged claim to the envelope
   metadata. `EXPIRES_AT` bounds the local handoff independently of the
   authority's invitation TTL.
5. **Locally generated device key.** The guest generates the peer key and CSR;
   no private key is delivered by the envelope or authority.
6. **Idempotence without replacement.** A successful receipt is bound to the
   same claim and instance. An existing identity without that exact receipt is
   never replaced.
7. **Partial cleanup.** A failure after the adapter starts removes only an
   identity whose instance-bound `test-mode` marker it wrote.
8. **Test-only local revocation.** `fungos-enrollment-cleanup --revoke` removes
   the local test identity and writes a revocation receipt. It explicitly does
   **not** claim network revocation: the peer certificate remains valid at other
   peers until the test CA is destroyed or `mycelium-pdnh` lands.

## Envelope contract

The envelope is an 8 MiB ext4 image, label `FUNGOS_CLAIM`, mode `0600`:

| File | Mode | Contents |
| --- | --- | --- |
| `enrollment.env` | `0600` | `SCHEMA=2`, `MODE=test-only`, `PROFILE`, `PEER_NAME`, `SITE`, `INSTANCE_ID`, `AUTHORITY`, `CA_SHA256`, `CLAIM_SHA256`, `PEERS`, `PREFLIGHT=/v1/enrollment/ca`, `ISSUED_AT`, `EXPIRES_AT` |
| `ca.pem` | `0644` | public authority CA, verified against `CA_SHA256` before claim staging and transmission |
| `claim` | `0600` | the `MYC1-` peer claim |
| `first-contact.env` | `0600` | `PROFILE=fungos-qemu` |

Operator flow:

```sh
# Authority: mint a short-lived, single-use peer invitation. `pair` waits for
# one redemption and prints the claim; keep it out of the repository.
mycelium pair --kind peer --name muse-install-test-01 --site beachhead \
  --peer 127.0.0.1:1 --ttl 10m --credential-ttl 2h
# ^ blackhole seed: membership is activated only after the CA pin is verified.

# Build host: bind the claim to one QEMU instance and pin the authority CA.
fungOS/qemu/scripts/build-enrollment-envelope.sh \
  --claim /secure/claim \
  --output /secure/muse-install-test.img \
  --instance-id 11111111-2222-3333-4444-555555555555 \
  --authority http://192.0.2.1:8788 \
  --ca /secure/test-enrollment-ca/ca.pem \
  --peer-name muse-install-test-01 --site beachhead \
  --peers 100.120.101.5:7443

# QEMU: the UUID is the instance binding; the envelope is read-only.
qemu-system-x86_64 ... \
  -uuid 11111111-2222-3333-4444-555555555555 \
  -drive if=virtio,format=raw,readonly=on,file=/secure/muse-install-test.img
```

Success is the serial line
`FUNGOS_ENROLLMENT_OK peer=... instance=... ca_sha256=...`. The staged claim is
removed after success. The host must detach and delete the envelope after the
boot; the guest cannot delete read-only media.

## Platform plan

### QEMU bootable image (implemented and exercised)

Use the existing `fungOS/qemu` initramfs/root disk and `fungos-first-contact`
adapter interface. This is the only implemented path in this ADR. It is
test-only: isolated bridge, test authority, disposable disk, no production
enrollment.

The `muse-fleet` harness now boots the real
`fungos-qemu-20261205.qcow2` through OVMF with a per-node overlay, a per-node
read-only enrollment envelope, a per-node QEMU UUID, and a per-fleet
`mycelium pair` authority behind the CA preflight proxy. Real guest evidence:

- two fleets, one node each, both enrolled with distinct CA pins;
- cross-fleet negative (fleet B claim, fleet A CA pin) blocked at preflight with
  no claim/CSR transmission;
- replay negative (fresh overlay, same consumed envelope) did not enroll a
  second identity;
- real guest cleanup/revocation after successful enrollment: identity gone and
  `FUNGOS_ENROLLMENT_REVOKED` receipt present;
- Mycelium unit test `invitation_is_consumed_only_once` passed.

### PXE/iPXE (design only)

The current chain (TFTP iPXE, HTTP kernel/initramfs pinned by SHA-256, serial
proof) is an integrity check by the same server, not a signed boot chain. Do not
deliver a claim through TFTP, iPXE scripts, kernel arguments, or unauthenticated
HTTP.

Production PXE requires, in order:

1. UEFI Secure Boot with a signed shim/UKI and a reviewed key ceremony.
2. A signed artifact manifest (kernel, initramfs, base rootfs, iPXE/UKI) with a
   pinned trust root, not only a digest fetched beside the artifact.
3. An authenticated post-boot claim endpoint over HTTPS with a pinned CA, where
   the device proves possession of a locally generated key (CSR) or a
   hardware-backed attestation, and the authority returns one short-lived
   one-use claim.
4. The same instance-bound envelope contract, with the instance identity supplied
   by the platform (TPM EK/attestation or an operator-approved serial) rather
   than a MAC address.
5. Replay/clone rejection at the authority, not only in the guest.

Until 1-4 exist, physical PXE enrollment remains unimplemented and must fail
closed. The QEMU claim disk is not the physical PXE delivery model.

### Boat.dev (design only)

Boat is a full Ubuntu VM behind Edgerunner's `Backend` trait
(`edgerunner-ha/src/boat.rs`). Do not bake a claim into the snapshot. The
adapter should:

1. create a sandbox in the existing backend;
2. write the claim into an owner-only path in the guest over the authenticated
   Boat API (`exec` stdin or a file channel), never argv or an image;
3. bind the envelope to the sandbox's stable run id or a provider instance id;
4. run the same `fungos-first-contact` adapter;
5. delete the claim file and stop/delete the sandbox on failure.

Boat's per-run environment file is suitable for non-secret configuration, not
for the claim. A stop is a disk snapshot, so a snapshot must not contain a
claim; the next run gets a new one-use claim.

### Shroud VM (design only)

Shroud's control request already carries block volumes
(`shroud_config`) and the persistent-directory schema has `seedPath`
(`edgerunner-ha/src/service.rs`). Use that seam to attach a read-only claim
volume or stage an owner-only file before start. Bind the envelope to the Shroud VM name/metadata. Do not place the
claim in the image, `process.args`, or the environment. Shroud's controller
runtime identity is fixed before first boot (`shared-infra-d6w`); the enrollment
adapter must not change it.

### Linux simulated mobile devices (design only)

The same first-contact contract can run on a QEMU ARM64/virt device or a
container-backed simulated handset. The device identity must come from a stable
platform instance id, not a hostname or MAC. The simulator must present a
read-only claim envelope or an authenticated provisioning API. No mobile-specific
identity service is introduced; OIDC/passkey enrollment remains a separate human
identity concern. This is not implemented and has no production claim.

## Preflight contract and current blocker

The canonical Mycelium pairing listener (`mycelium pair`) does **not** expose a
CA preflight endpoint today, and `mycelium setup` sends the claim/CSR before it
returns or verifies the enrollment CA. A post-enrollment CA check alone is not
sufficient for this security requirement.

The bounded test contract is:

```text
GET <AUTHORITY>/v1/enrollment/ca
200 application/x-pem-file
<body: exact ca.pem bytes>
```

The guest must verify `sha256(body) == CA_SHA256` before invoking
`mycelium setup`. The `muse-fleet` test harness implements this endpoint in a
small proxy in front of the real `mycelium pair` redeem listener; the proxy
serves only public CA bytes and forwards `/v1/invite/redeem` to the existing
Mycelium authority. It is not a second CA, IdP, invitation store or control
plane.

Production is blocked until the pairing gateway itself implements this
preflight endpoint (or `mycelium setup` gains an equivalent pre-transmit CA
check). Until then only the harness proxy path is tested, and the generic
`mycelium setup` path must not be described as secure enrollment.

## Invariants and tests

The implementation lives in `fungOS/qemu`:

- `scripts/build-enrollment-envelope.sh`
- `rootfs-overlay/usr/libexec/fungos-enroll-lib`
- `rootfs-overlay/usr/libexec/fungos-enroll-test`
- `rootfs-overlay/usr/libexec/fungos-enrollment-cleanup`
- `rootfs-overlay/usr/libexec/fungos-mount-claim-envelope`
- `tests/enrollment-envelope.sh`

`tests/enrollment-envelope.sh` covers:

- valid envelope metadata and claim digest;
- rejection of a claim for another authority;
- rejection of an access claim used as a peer claim;
- rejection of an expired envelope;
- CA pin match and mismatch;
- authority preflight CA mismatch fails before the fake `mycelium` is invoked;
- claim endpoint/name/kind checked before transmission;
- real seed list written only after the CA pin passes;
- instance mismatch before setup;
- idempotent same-claim/same-instance boot;
- cleanup removing only an instance-bound test identity;
- refusal to remove an identity bound to another instance;
- local revocation receipt;
- real-guest cross-fleet claim/CA mismatch blocked before transmit;
- real-guest replay with a fresh overlay does not produce a second identity.

Run:

```sh
fungOS/qemu/scripts/check.sh
```

The test requires `mkfs.ext4` and `debugfs`, but not root, QEMU, a live authority,
or a real claim.

## Revocation and production gates

There is no production peer-certificate revocation in the current Mycelium mesh.
The local test revocation receipt is not a substitute. Production cutover is
blocked until all of these are true:

1. `mycelium-pdnh` provides durable revocation tombstones/generation floors and
   a peer can be retired by node id.
2. The authority can revoke one enrollment without destroying the test CA.
3. PXE has a signed boot chain and authenticated claim delivery.
4. A QEMU canary and a real hardware canary prove replay, clone and revocation
   rejection end to end.
5. The image worker `muse-install-test` and the reliability epic
   `shared-infra-4n9` have accepted the adapter contract and failure receipts.

No production enrollment, cutover, or image publication is part of this ADR.

## Consequences

- We get a real, testable first-boot path that uses the existing Mycelium
  authority and does not create a parallel control plane.
- The adapter is deliberately narrow: it is QEMU-only and refuses legacy
  claim-only media.
- PXE, Boat, Shroud and simulated-mobile remain design work; claiming otherwise
  would be a false delivery.
- The biggest unresolved security item is peer revocation. It is named here
  rather than hidden behind a local cleanup receipt.
