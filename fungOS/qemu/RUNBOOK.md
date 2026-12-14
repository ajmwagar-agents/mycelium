# Isolated QEMU first-boot runbook

## Prerequisites

Use an x86_64 Linux KVM host with QEMU, OVMF, dnsmasq, iPXE, `jq`, `cpio`, a
static BusyBox, and the Rust workspace. The proven host is Agora-One. Keep all
runtime state beneath `~/.cache/fungos-qemu`; build artifacts belong beneath
`~/.cache/fungos-build`.

## Build and plan

1. Build and inspect `fungOS/base` using its runbook.
2. Build the QEMU initramfs with `scripts/build-initramfs.sh`, supplying the
   base tar, `rootfs-overlay`, and output path.
3. Calculate SHA-256 for the iPXE loader, kernel, base tar, and initramfs.
4. Update `first-boot.request.json` with those observed digests and the isolated
   server address.
5. Run `genesis-dnsmasq plan` and review the complete JSON before applying it.
6. Import the kernel and initramfs with `genesisctl artifact put`; install the
   two rendered scripts with `genesisctl boot put`.

Do not extract JSON strings with `jq -r`: it appends a newline. Use `jq -j` so
the applied file remains byte-identical to the reviewed plan.

## Isolated runtime

1. Create a bridge named `genesis0` at `192.0.2.1/24` and a persistent TAP
   named `genesis-tap`, owned by the invoking user. Attach only that TAP. Never
   attach a physical interface.
2. Start a lease-only dnsmasq from `lease-dnsmasq.conf`.
3. Validate and start the reviewed Genesis ProxyDHCP configuration. Its TFTP
   root must contain only `ipxe-amd64.efi`.
4. Start `genesisd` on `192.0.2.1:8088`; fetch `/health`, both iPXE files, and
   both digest-pinned artifacts before starting the guest.
5. Create a sparse disposable disk:

   ```console
   qemu-img create -f qcow2 ~/.cache/fungos-qemu/fungos-qemu-01.qcow2 8G
   ```

6. Boot OVMF/Q35 with KVM, 2 GiB RAM, the qcow2 disk, `genesis-tap`, MAC
   `52:54:00:12:34:56`, serial output, and network-first boot order.
7. Success requires `NBP file downloaded successfully`, the Genesis HTTP boot
   URL, `fungOS initramfs entering systemd`, `FUNGOS_QEMU_NETWORK_OK` with a
   global address, and `FUNGOS_QEMU_BOOT_OK` in the serial log.
8. Construct a `ProxyDhcpObservation` from the applied bytes and run
   `genesis-dnsmasq verify`; all postconditions must pass.

## Cleanup

1. Stop the QEMU process by its exact `fungos-genesis-first-boot` name.
2. Stop only the PID files created for Genesis, ProxyDHCP, and lease-only DHCP.
3. Delete `genesis-tap`, then `genesis0`.
4. Confirm both interfaces and all named processes are absent.
5. Retain or explicitly remove the qcow2, serial log, plan, observation, and
   Genesis state. They are evidence and are not deleted automatically.

## Bounded test-only peer enrollment

The bounded adapter is documented in
[ADR-2026-12-06-test-only-enrollment.md](ADR-2026-12-06-test-only-enrollment.md).
It is QEMU-only and test-only. It reuses the existing Mycelium peer invitation
and `mycelium setup` path; no second CA, IdP, identity registry, or control
plane is introduced.

Build Mycelium on the Linux host for `x86_64-unknown-linux-musl`. Verify it
executes inside the Debian root filesystem before passing its absolute path as
`MYCELIUM_BINARY` to `build-initramfs.sh`. A binary linked to the host's newer
glibc may boot successfully into Linux but fail before starting enrollment.

Issue a short-lived, single-use peer invitation with a reachable authority and
mesh seed. Store the printed claim outside the repository in a mode-0600 file.
Then bind that claim to one QEMU instance and pin the authority CA:

```sh
./scripts/build-enrollment-envelope.sh \
  --claim /secure/claim \
  --output /secure/muse-install-test.img \
  --instance-id 11111111-2222-3333-4444-555555555555 \
  --authority http://192.0.2.1:8788 \
  --ca /secure/test-enrollment-ca/ca.pem \
  --peer-name muse-install-test-01 --site beachhead \
  --peers <real-seed>:7443
```

Delete the plaintext claim after creating the image. Attach the image to the
guest as a read-only raw VirtIO disk and launch QEMU with the same instance id:

```console
-drive if=virtio,format=raw,readonly=on,file=/secure/muse-install-test.img
-uuid 11111111-2222-3333-4444-555555555555
```

The guest mounts the envelope read-only, verifies schema, instance id, claim
digest, expiry and the pinned public `ca.pem`, stages the claim into mode-0600
tmpfs, and unmounts the envelope. `fungos-enroll-test` then fetches
`<AUTHORITY>/v1/enrollment/ca`, verifies that CA against `CA_SHA256` **before**
transmitting anything, and only then invokes:

```sh
mycelium setup --claim-file /run/fungos-first-contact/claim \
  --path /var/lib/mycelium --system-service --no-local-frontdoor
```

The guest generates its private key locally; the authority only signs the CSR.
The invitation uses a blackhole seed. After the installed CA pin is verified,
the adapter writes the real `PEERS`, restarts the service, writes a receipt, and
removes the staged claim. A failure removes only the instance-bound test
identity it created.

The canonical `mycelium pair` listener does not expose the preflight endpoint
today. The `muse-fleet` harness proxy implements the contract for the real guest
test; production remains blocked until the pairing gateway or `mycelium setup`
implements an equivalent pre-transmit CA check.

For this experiment, use a second QEMU user-mode NIC to reach the LAN pairing
authority. Keep the PXE NIC on the isolated bridge. No physical interface is
attached to that bridge.

Success is the serial line `FUNGOS_ENROLLMENT_OK peer=... instance=...
ca_sha256=...`; enrollment success is separate from `FUNGOS_QEMU_BOOT_OK`.
Detach and delete the envelope image once enrollment is verified. Treat the
image as a secret until it is deleted, including after a failed boot.

Local test cleanup and revocation receipt:

```sh
/usr/libexec/fungos-enrollment-cleanup --revoke "test complete"
```

This removes the local test identity only. It is **not** a network peer
revocation. Destroy the ephemeral test enrollment CA and remove the node from
test seeds/access, or wait for `mycelium-pdnh` peer revocation.

The legacy `scripts/build-claim-envelope.sh` and claim-only media are retained
only for the historical evidence in `FIRST_BOOT.md`; the new mount adapter
refuses media without `enrollment.env`.

## TV console streaming on Agora-One

The existing `unibus-qemu` adapter can stream the guest without installing
Unibus or Canvas inside the base image. QEMU exposes loopback-only VNC on
`127.0.0.1:5901` and its owner-local QMP socket at
`/run/qemu-canvas-demo/demo.qmp`. The installed adapter configuration is
`~/.config/unibus/qemu.json` on Agora-One; Unibus owns the media announcement
and input boundary, while GStreamer sends NVENC H.264/MPEG-TS to the receiver.

The 2026-10-05 display experiment uses the already verified kernel and base
initramfs directly with QEMU `-kernel` and `-initrd`. This is a display test,
not another PXE or enrollment proof. There is no claim envelope or writable
system disk attached. Add `console=ttyS0,115200n8 console=tty0` to the kernel
arguments to show the boot console in VNC while retaining serial evidence.
The current image is a text-console base, not the future fungOS-edge desktop.

On Agora-One, `fungos-qemu-tv.service` is a transient system unit running as
`ajmwagar` with the supplementary `kvm` group; the user service manager did not
have the newly granted KVM group. Its serial log is
`~/.cache/fungos-qemu/tv-console.log`. `unibus-qemu.service` remains a transient
user unit and advertises the existing `agora-qemu-demo` stream, preserving the
receiver's source binding. VNC is not exposed to the LAN.

On the home-pi receiver, use the compositor account (`ajm`), not a separate
Mycelium-created SSH account:

```sh
echo 'workspace switch qemu' | canvasctl
echo 'inspect' | canvasctl
echo 'surfaces' | canvasctl
```

The installed `canvasctl` accepts commands on stdin. The documented positional
form in the upstream QEMU demo is not accepted by this installed version.
The selected workspace has a visible `agora-qemu-display` live-video surface.
Verify advancing frames under `/run/user/1000/dock/canvas/video-frames` and
the decoder process; an active producer alone does not prove receiver display.

Stop this experiment without stopping unrelated services:

```sh
# On Agora-One; leaves the separately managed media adapter available.
sudo systemctl stop fungos-qemu-tv
```

These transient units are not reboot-persistent. The experiment replaces the
previous empty QEMU demo on this stream, not the TV's compositor or layout.

## Persistent root experiment

Set `ROOTFS_IMAGE_OUTPUT` when running `scripts/build-initramfs.sh` as root.
The builder creates a new sparse 8 GiB ext4 image labeled `FUNGOS_ROOT`,
normalizes copied files to root ownership, and leaves machine-ID generation to
first boot. It refuses an existing image path. The output contains the same
Debian root, QEMU overlay, and optional static Mycelium binary as the initramfs.

Attach the image as a writable VirtIO disk and add
`fungos.root=LABEL=FUNGOS_ROOT` to the kernel arguments. The bootstrap waits at
most ten attempts for the labeled disk and switches root onto it. A missing or
invalid disk fails instead of silently using an ephemeral RAM root. Without
that argument the original RAM-root experiment remains available.

[`fungos-qemu-tv.service`](fungos-qemu-tv.service) records the Agora-One test
deployment. Unlike the earlier transient unit, it is installed under
`/etc/systemd/system`; it is deliberately not enabled for automatic host boot.
The kernel and initramfs are still supplied by the QEMU host: this is not yet
a standalone UEFI/GRUB disk installation or a physical-machine installer.

Use a claim disk only on the first un-enrolled boot. After successful setup,
detach and delete it. `/var/lib/mycelium`, `/etc/machine-id`, SSH host keys,
and `/etc/hostname` now live on the disk. Subsequent first-contact execution
skips claim-media handling when the enrolled certificate exists.

The claim disk is only the QEMU handoff adapter. Physical PXE needs an
authenticated, server-validated HTTPS claim handoff with an expiring one-use
secret staged into `/run`, then the same `setup --claim-file` consumption.
Never treat a MAC address alone as authority to disclose a claim or place a
claim in TFTP, kernel arguments, unauthenticated HTTP, or public boot logs.

## Isolated signed-update and rollback runbook

Use the guest's existing shared authority resolver, with a disposable test
root trusted only by that guest and an isolated channel (`fungos-qemu-test`).
Disconnect mesh seeds for the test; do not publish its artifacts from a
production node. Store candidates beneath `/var/lib/mycelium/test-candidates`,
not `/tmp`: the managed daemon uses `PrivateTmp` and cannot read the SSH
session's `/tmp`. Use `MYCELIUM_HOME=/var/lib/mycelium` and
`MYCELIUM_NO_AUTOSTART=1` for diagnostic CLI invocations.

1. Generate a test signer with `releases keygen`, configure its public key in
   `MYCELIUM_AUTHORITY_KEYS`, and restart the managed daemon.
2. Publish a compatible static binary with `releases publish --write`, then
   bootstrap it with `update apply --channel fungos-qemu-test --write`.
3. Compile [`tests/failing-update.rs`](tests/failing-update.rs) on Agora-One
   with the musl target. It passes candidate self-check but intentionally exits
   instead of running a daemon. Sign and publish it only in this isolated test.
4. Apply the broken release. Require an explicit rollback error, an active
   recovered system service, and the previous installed binary's digest.
5. Bootstrap a healthy release, publish a newer healthy artifact, then enable
   the test update policy. The minimum permitted test values are age `60s`,
   rollout window `300s`, and retry backoff `300s`; do not weaken validation.
6. Verify the system timer and runner load the enrolled `node.env`, respect the
   age/rollout delay, and activate only after eligibility. A diagnostic
   `systemctl start mycelium-update.service` exercises the same automatic runner.
7. Reboot without claim media. Compare certificate, machine-ID, installed
   binary, and update-state digests and confirm service readiness.
8. Disable the test policy, remove the private test signer, restore mesh seeds
   and production trust configuration, and verify peer convergence again.

The failure test exposed an unmanaged socket daemon masking a broken managed
replacement. Update activation now checks Unix socket peer credentials against
systemd's `MainPID`, both before replacement and during readiness checks.
