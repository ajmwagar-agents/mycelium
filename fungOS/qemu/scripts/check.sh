#!/bin/sh
set -eu

base_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
for script in "$base_dir"/scripts/*.sh "$base_dir"/tests/enrollment-envelope.sh \
  "$base_dir"/rootfs-overlay/init \
  "$base_dir"/rootfs-overlay/usr/libexec/fungos-qemu-proof \
  "$base_dir"/rootfs-overlay/usr/libexec/fungos-enroll-lib \
  "$base_dir"/rootfs-overlay/usr/libexec/fungos-enroll-test \
  "$base_dir"/rootfs-overlay/usr/libexec/fungos-enrollment-cleanup \
  "$base_dir"/rootfs-overlay/usr/libexec/fungos-mount-claim-envelope \
  "$base_dir"/rootfs-overlay/usr/lib/fungos/first-contact.d/mycelium; do
  sh -n "$script"
done
grep -q 'FUNGOS_QEMU_BOOT_OK' \
  "$base_dir/rootfs-overlay/usr/libexec/fungos-qemu-proof"
grep -q 'After=network-online.target' \
  "$base_dir/rootfs-overlay/usr/lib/systemd/system/fungos-qemu-proof.service"
grep -q 'exec /usr/libexec/fungos-enroll-test' \
  "$base_dir/rootfs-overlay/usr/lib/fungos/first-contact.d/mycelium"
grep -q 'ConditionPathExists=/run/fungos-first-contact/enrollment.env' \
  "$base_dir/rootfs-overlay/etc/systemd/system/fungos-first-contact.service.d/10-qemu-claim-envelope.conf"
grep -q 'install -m 0600 "$metadata" "$staging/enrollment.env"' \
  "$base_dir/rootfs-overlay/usr/libexec/fungos-mount-claim-envelope"
grep -q "trap .*umount.*EXIT" \
  "$base_dir/rootfs-overlay/usr/libexec/fungos-mount-claim-envelope"
grep -q 'FUNGOS_ENROLLMENT_OK' \
  "$base_dir/rootfs-overlay/usr/libexec/fungos-enroll-test"
grep -q 'refusing to replace existing identity' \
  "$base_dir/rootfs-overlay/usr/libexec/fungos-enroll-test"
grep -q 'not a network peer revocation' \
  "$base_dir/rootfs-overlay/usr/libexec/fungos-enrollment-cleanup"

if command -v mkfs.ext4 >/dev/null && command -v debugfs >/dev/null; then
  "$base_dir/tests/enrollment-envelope.sh"
fi

echo "fungOS QEMU overlay validated"
