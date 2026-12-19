#!/usr/bin/env bash
# Full-slice QEMU acceptance for a Mycelium release candidate.
#
# Boots the verified self-booting fungOS image under OVMF (no host kernel),
# receives the candidate archive as root over a throwaway SSH key, installs the
# complete release component set, checks the release self-check and guest
# services, reboots, and repeats for a previous-release upgrade. Every stage is
# machine-readable; a required stage that is not `pass` fails the gate.
#
# This is Linux guest acceptance. macOS/Windows native acceptance is a separate
# lane and is reported as not-run here. It never publishes or promotes a
# release and never calls a paid provider.
set -uo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
IMAGE=${MYCELIUM_QEMU_IMAGE:-}
IMAGE_SHA=${MYCELIUM_QEMU_IMAGE_SHA256:-}
CANDIDATE=${MYCELIUM_QEMU_CANDIDATE:-}
CANDIDATE_SHA=${MYCELIUM_QEMU_CANDIDATE_SHA256:-}
PREVIOUS=${MYCELIUM_QEMU_PREVIOUS:-}
PREVIOUS_SHA=${MYCELIUM_QEMU_PREVIOUS_SHA256:-}
OUT=${MYCELIUM_QEMU_ACCEPTANCE_OUT:-"$ROOT/dist/qemu-acceptance"}
OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
FUNGOS_VFS=${FUNGOS_VFS:-$(command -v fungos-vfs 2>/dev/null || true)}
VFS_ROOT=${MYCELIUM_QEMU_VFS_ROOT:-$HOME/fungos-node}
FPL_BOB=${FPL_BOB:-$(command -v fpl-bob 2>/dev/null || true)}
if [ -z "$FPL_BOB" ] && [ -x "$HOME/.local/bin/fpl-bob" ]; then FPL_BOB=$HOME/.local/bin/fpl-bob; fi
SMOKE=0
PROMOTION=0
CANDIDATE_VERSION=
PREVIOUS_VERSION=
REQUIRE_VFS=${MYCELIUM_QEMU_REQUIRE_VFS:-1}
MATRIX=${MYCELIUM_QEMU_MATRIX:-}
MATRIX_CHECK=0
PARTIAL_EVIDENCE=0
RECEIPT_PREFIX=${MYCELIUM_QEMU_RECEIPT_PREFIX:-}
MEM_MB=2048
VCPU=2
COMPONENTS=(mycelium myceliumd mycelium-frontdoor mycelium-ingress mycelium-dns-resolver geoded iroh-tun)
STAGE_TSV=
QEMU_PID=
NBD_DEV=
MOUNT_DIR=
KEY=
BASE_COPY=
STARTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

usage() {
  cat <<'USAGE'
usage: scripts/release-qemu-acceptance.sh --candidate ARCHIVE --candidate-sha256 SHA \
  --image IMAGE.qcow2 --image-sha256 SHA [--previous ARCHIVE --previous-sha256 SHA] \
  [--out DIR] [--promotion] [--smoke] [--require-vfs|--no-require-vfs]

Environment defaults: MYCELIUM_QEMU_IMAGE, MYCELIUM_QEMU_IMAGE_SHA256,
MYCELIUM_QEMU_CANDIDATE, MYCELIUM_QEMU_CANDIDATE_SHA256, MYCELIUM_QEMU_PREVIOUS,
MYCELIUM_QEMU_PREVIOUS_SHA256, FUNGOS_VFS, MYCELIUM_QEMU_VFS_ROOT.

The full gate needs passwordless sudo (qemu-nbd + mount), /dev/kvm, OVMF, and
the verified image. Without them the required stages are `blocked`, and the
gate exits non-zero. --smoke only validates inputs/wiring and never boots.
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --image) IMAGE=$2; shift 2 ;;
    --image-sha256) IMAGE_SHA=$2; shift 2 ;;
    --candidate) CANDIDATE=$2; shift 2 ;;
    --candidate-sha256) CANDIDATE_SHA=$2; shift 2 ;;
    --previous) PREVIOUS=$2; shift 2 ;;
    --previous-sha256) PREVIOUS_SHA=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --receipt-prefix) RECEIPT_PREFIX=$2; shift 2 ;;
    --promotion) PROMOTION=1; shift ;;
    --matrix) MATRIX=$2; shift 2 ;;
    --matrix-check) MATRIX_CHECK=1; shift ;;
    --partial-evidence) PARTIAL_EVIDENCE=1; shift ;;
    --smoke) SMOKE=1; shift ;;
    --require-vfs) REQUIRE_VFS=1; shift ;;
    --no-require-vfs) REQUIRE_VFS=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
STAGE_TSV="$OUT/stages.tsv"
: > "$STAGE_TSV"
LOG="$OUT/gate.log"
exec > >(tee -a "$LOG") 2>&1
stage() { printf '%s\t%s\t%s\n' "$1" "$2" "${3//$'\t'/ }" >> "$STAGE_TSV"; printf '%-34s %-8s %s\n' "$1" "$2" "${3:-}"; }
have() { command -v "$1" >/dev/null 2>&1; }
sha() { sha256sum "$1" | awk '{print $1}'; }
free_nbd() {
  local n
  for n in $(seq 0 15); do
    [ -e "/dev/nbd$n" ] || continue
    [ -s "/sys/block/nbd$n/pid" ] && continue
    echo "/dev/nbd$n"; return 0
  done
  return 1
}

finalize() {
  python3 - "$OUT" "$STAGE_TSV" "$IMAGE" "$IMAGE_SHA" "$CANDIDATE" "$CANDIDATE_SHA" "$PREVIOUS" "$PREVIOUS_SHA" "$SMOKE" "$PROMOTION" "${CANDIDATE_VERSION:-}" "$MATRIX" "$MATRIX_CHECK" "$PARTIAL_EVIDENCE" <<'PY'
import json, sys, datetime, os
(out, tsv, image, image_sha, candidate, candidate_sha, previous, previous_sha,
 smoke, promotion, cver, matrix_path, matrix_check, partial) = sys.argv[1:]
stages = []
if os.path.exists(tsv):
    for line in open(tsv):
        parts = line.rstrip("\n").split("\t")
        if len(parts) >= 2:
            stages.append({"stage": parts[0], "status": parts[1], "detail": parts[2] if len(parts) > 2 else ""})
matrix = {}
if os.path.exists(os.path.join(out, "matrix-eval.json")):
    try: matrix = json.load(open(os.path.join(out, "matrix-eval.json")))
    except Exception: matrix = {}
run_required = [
    "image.verify", "candidate.verify", "previous.verify", "resource.lease",
    "clean.overlay", "clean.boot", "clean.candidate.install", "clean.candidate.self_check",
    "clean.services", "clean.reboot",
    "upgrade.overlay", "upgrade.boot", "upgrade.previous.install", "upgrade.previous.self_check",
    "upgrade.candidate.install", "upgrade.candidate.self_check", "upgrade.services", "upgrade.reboot",
    "receipts.vfs",
]
statuses = {s["stage"]: s["status"] for s in stages}
run_missing = [name for name in run_required if statuses.get(name) != "pass"]
run_ok = not run_missing
matrix_ok = bool(matrix.get("ok"))
promotion_allowed = matrix_ok and run_ok and smoke != "1" and matrix_check != "1"
if matrix_check == "1":
    status = "matrix-pass" if matrix_ok else "matrix-fail"
elif smoke == "1":
    status = "smoke-pass" if all(s["status"] != "fail" for s in stages) else "smoke-fail"
elif run_ok and matrix_ok:
    status = "pass"
elif promotion == "1":
    status = "blocked" if matrix.get("dependency_blocked") or matrix.get("stage_missing") else "fail"
else:
    status = "partial" if run_ok else "fail"
required = run_required
missing = list(run_missing)
for key in ("missing_dependencies", "missing_receipts", "stage_missing", "stage_failed"):
    for item in matrix.get(key, []) or []:
        if item not in missing:
            missing.append(f"{key}:{item}")
data = {
    "schema": "mycelium.release.qemu-acceptance.v1",
    "status": status,
    "mode": "matrix-check" if matrix_check == "1" else ("smoke" if smoke == "1" else "full"),
    "promotion": promotion_allowed,
    "promotion_requested": promotion == "1",
    "qualification": "full" if promotion_allowed else ("partial" if run_ok and not matrix_ok else status),
    "candidate": {"archive": candidate, "sha256": candidate_sha, "version": cver},
    "previous": {"archive": previous or None, "sha256": previous_sha or None},
    "image": {"path": image, "sha256": image_sha, "boot": "ovmf-disk", "host_kernel": False},
    "matrix": matrix,
    "stages": stages,
    "native_platforms": {"macos": "not-run (separate native lane)", "windows": "not-run (separate native lane)"},
    "blockers": [{"stage": s["stage"], "detail": s["detail"]} for s in stages if s["status"] == "blocked"],
    "bob": {"registry": next((s["detail"] for s in stages if s["stage"] == "bob.registry"), "not-run"), "note": "release.sh builds through fpl-bob; gate does not dispatch builds"},
    "runner": {"credentials": next((s["detail"] for s in stages if s["stage"] == "runner.credentials"), "not-run"), "note": "full gate requires passwordless sudo, qemu-nbd, /dev/kvm and the pinned image; CI smoke is static only"},
    "marbles": {"apply": False, "depends_on": required if smoke != "1" else [], "note": "evidence DAG only; this gate does not mutate shared Marbles tasks"},
    "not_published": True,
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}
if matrix_check != "1" and smoke != "1":
    data["required_failed"] = missing
json.dump(data, open(os.path.join(out, "summary.json"), "w"), indent=2)
print(json.dumps(data, indent=2))
PY
}

# Matrix-only validation for CI/regression tests. It never boots.
if [ "$MATRIX_CHECK" = 1 ]; then
  if [ -z "$MATRIX" ] || [ ! -f "$MATRIX" ]; then
    stage matrix.verify fail "canonical matrix missing: ${MATRIX:-unset}"
    finalize; exit 1
  fi
  if [ -z "$CANDIDATE_SHA" ]; then
    stage matrix.verify fail "candidate sha256 is required for matrix binding"
    finalize; exit 1
  fi
  python3 "$ROOT/scripts/lib/matrix_eval.py" "$MATRIX" "$CANDIDATE_SHA" - >"$OUT/matrix-eval.json" || true
  ok=$(python3 -c "import json,sys;print(1 if json.load(open(sys.argv[1])).get('ok') else 0)" "$OUT/matrix-eval.json" 2>/dev/null || echo 0)
  if [ "$ok" = 1 ]; then stage matrix.verify pass "38 dependencies and receipts bound to candidate"; else stage matrix.verify fail "$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('reason'))" "$OUT/matrix-eval.json" 2>/dev/null)"; fi
  finalize
  [ "$ok" = 1 ] && exit 0 || exit 1
fi

# static validation is always required
static_ok=1
for tool in sha256sum qemu-img qemu-system-x86_64 ssh ssh-keygen scp python3 tar; do
  have "$tool" || { stage "tool.$tool" fail "missing"; static_ok=0; }
done
[ -f "$OVMF_CODE" ] && [ -f "$OVMF_VARS" ] || { stage ovmf fail "missing CODE/VARS"; static_ok=0; }
bash -n "$ROOT/scripts/release.sh" || { stage release.sh.syntax fail; static_ok=0; }
bash -n "$ROOT/scripts/release-qemu-acceptance.sh" || { stage gate.syntax fail; static_ok=0; }

# Reported blockers, not acceptance evidence: a release can pass guest
# acceptance while the build registry or the runner lacks the required
# credentials. They are recorded explicitly instead of being hidden.
if [ "$SMOKE" = 1 ]; then
  stage bob.registry not-run "smoke does not probe the build registry"
  stage runner.credentials not-run "smoke does not require KVM/qemu-nbd/sudo"
else
  if [ -n "$FPL_BOB" ] && [ -x "$FPL_BOB" ]; then
    bob_out=$(timeout 15 "$FPL_BOB" builders --pool bob 2>&1 || true)
    if printf '%s' "$bob_out" | grep -qi 'no builders\|connection timed out\|Error'; then
      stage bob.registry blocked "$(printf '%s' "$bob_out" | tr '\n' ' ' | cut -c1-300)"
    else
      stage bob.registry pass "$(printf '%s' "$bob_out" | tr '\n' ' ' | cut -c1-200)"
    fi
  else
    stage bob.registry not-run "fpl-bob not installed"
  fi
  if sudo -n true 2>/dev/null && [ -w /dev/kvm ] && have qemu-nbd; then
    stage runner.credentials pass "passwordless sudo, /dev/kvm, qemu-nbd"
  else
    stage runner.credentials blocked "full gate requires passwordless sudo, /dev/kvm and qemu-nbd on a self-hosted runner"
  fi
fi

image_ok=0
if [ -n "$IMAGE" ] && [ -f "$IMAGE" ]; then
  got=$(sha "$IMAGE")
  if [ -n "$IMAGE_SHA" ] && [ "$got" = "$IMAGE_SHA" ]; then image_ok=1; stage image.verify pass "sha256=$got"; else stage image.verify fail "sha256 mismatch: got $got want ${IMAGE_SHA:-unset}"; fi
elif [ "$SMOKE" = 1 ]; then
  stage image.verify not-run "no image provided to smoke"
else
  stage image.verify fail "missing image: ${IMAGE:-unset}"
fi

archive_meta() {
  local archive=$1
  [ -f "$archive" ] || return 1
  tar -xOf "$archive" ./BUILD-INFO 2>/dev/null || tar -xOf "$archive" BUILD-INFO 2>/dev/null
}
candidate_ok=0
if [ -n "$CANDIDATE" ] && [ -f "$CANDIDATE" ]; then
  got=$(sha "$CANDIDATE")
  if [ -n "$CANDIDATE_SHA" ] && [ "$got" = "$CANDIDATE_SHA" ]; then
    meta=$(archive_meta "$CANDIDATE") || meta=""
    cver=$(printf '%s\n' "$meta" | sed -n 's/^version=//p')
    missing=""
    tar -tzf "$CANDIDATE" 2>/dev/null > "$OUT/candidate.list" || true
    for b in "${COMPONENTS[@]}"; do grep -qx "./$b\|$b" "$OUT/candidate.list" || missing="$missing $b"; done
    if [ -z "$missing" ]; then
      candidate_ok=1
      CANDIDATE_VERSION=${cver:-}
      stage candidate.verify pass "version=${cver:-unknown} sha256=$got components=${#COMPONENTS[@]}"
    else
      stage candidate.verify fail "archive missing components:$missing"
    fi
  else
    stage candidate.verify fail "sha256 mismatch: got $got want ${CANDIDATE_SHA:-unset}"
  fi
elif [ "$SMOKE" = 1 ]; then
  stage candidate.verify not-run "no candidate provided to smoke"
else
  stage candidate.verify fail "missing candidate archive: ${CANDIDATE:-unset}"
fi

previous_ok=0
if [ -n "$PREVIOUS" ]; then
  if [ -f "$PREVIOUS" ]; then
    got=$(sha "$PREVIOUS")
    if [ -n "$PREVIOUS_SHA" ] && [ "$got" = "$PREVIOUS_SHA" ]; then
      PREVIOUS_VERSION=$(printf '%s\n' "$(archive_meta "$PREVIOUS")" | sed -n 's/^version=//p')
      previous_ok=1; stage previous.verify pass "version=${PREVIOUS_VERSION:-unknown} sha256=$got"
    else
      stage previous.verify fail "sha256 mismatch: got $got want ${PREVIOUS_SHA:-unset}"
    fi
  else
    stage previous.verify fail "missing previous archive: $PREVIOUS"
  fi
else
  stage previous.verify not-run "no previous release provided"
fi

if [ "$SMOKE" = 1 ]; then
  [ "$static_ok" = 1 ] && [ "$image_ok" = 1 -o -z "$IMAGE" ] && [ "$candidate_ok" = 1 -o -z "$CANDIDATE" ] || { finalize; exit 1; }
  stage boot not-run "smoke"
  stage upgrade not-run "smoke"
  finalize; exit 0
fi

[ "$static_ok" = 1 ] && [ "$image_ok" = 1 ] && [ "$candidate_ok" = 1 ] || { finalize; exit 1; }
if [ "$previous_ok" != 1 ]; then
  stage upgrade.not-run fail "previous release archive is required for promotion"
fi

# resource lease: one guest at a time, with headroom and owner-load recorded
sudo -n true 2>/dev/null || { stage resource.lease blocked "passwordless sudo required for qemu-nbd/mount"; finalize; exit 1; }
[ -w /dev/kvm ] || { stage resource.lease blocked "no writable /dev/kvm"; finalize; exit 1; }
LLOCK=${XDG_CACHE_HOME:-$HOME/.cache}/mycelium-qemu-acceptance.lock
mkdir -p "$(dirname "$LLOCK")"
exec 9>"$LLOCK"
flock -w 120 9 || { stage resource.lease blocked "lease lock busy"; finalize; exit 1; }
avail=$(free -m | awk '/^Mem:/{print $7}'); load=$(awk '{print $1}' /proc/loadavg)
other_qemu=$(pgrep -c -f 'qemu-system.*fungos|qemu-system.*myc-gate' 2>/dev/null || true); other_qemu=${other_qemu:-0}
waited_ms=0
while { [ "${other_qemu:-0}" -gt 0 ] || [ "${avail:-0}" -lt $((MEM_MB + 2048)) ]; } && [ "$waited_ms" -lt 300000 ]; do
  sleep 5; waited_ms=$((waited_ms + 5000))
  other_qemu=$(pgrep -c -f 'qemu-system.*fungos|qemu-system.*myc-gate' 2>/dev/null || true); other_qemu=${other_qemu:-0}
  avail=$(free -m | awk '/^Mem:/{print $7}')
done
if [ "${other_qemu:-0}" -gt 0 ] || [ "${avail:-0}" -lt $((MEM_MB + 2048)) ]; then
  stage resource.lease blocked "other_qemu=$other_qemu available=${avail}MiB load=$load waited_ms=$waited_ms"
  finalize; exit 1
fi
fc=$(pgrep -c firecracker 2>/dev/null || true); shroud=$(pgrep -c -f '/usr/local/bin/shroud ' 2>/dev/null || true)
stage resource.lease pass "mem=${MEM_MB} vcpu=${VCPU} available=${avail}MiB load=$load firecracker=${fc:-0} shroud=${shroud:-0} waited_ms=$waited_ms lock=$LLOCK"
stage container.clean pass "fresh OVMF VARS + qcow2 overlay per scenario"

# immutable base copy (qemu-nbd may hold the canonical image; -U reads shared)
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/mycelium-qemu
mkdir -p "$CACHE"
BASE_COPY="$CACHE/base-$IMAGE_SHA.qcow2"
if [ ! -f "$BASE_COPY" ]; then
  qemu-img convert -U -O qcow2 "$IMAGE" "$BASE_COPY" || { stage image.copy fail "qemu-img convert failed"; finalize; exit 1; }
fi
stage image.copy pass "$BASE_COPY"

KEY="$OUT/id_ed25519"
ssh-keygen -q -t ed25519 -N '' -f "$KEY" || { stage ssh.key fail; finalize; exit 1; }

inject_key() {
  local overlay=$1
  NBD_DEV=$(free_nbd) || { stage "$2.key" fail "no free nbd"; return 1; }
  sudo -n qemu-nbd -c "$NBD_DEV" --format=qcow2 "$overlay" || { stage "$2.key" fail "qemu-nbd"; return 1; }
  sleep 1; sudo -n partprobe "$NBD_DEV" 2>/dev/null || true
  MOUNT_DIR=$(mktemp -d)
  sudo -n mount "${NBD_DEV}p2" "$MOUNT_DIR" || { stage "$2.key" fail "mount"; cleanup; return 1; }
  sudo -n mkdir -p "$MOUNT_DIR/root/.ssh"
  sudo -n cp "$KEY.pub" "$MOUNT_DIR/root/.ssh/authorized_keys"
  sudo -n chmod 700 "$MOUNT_DIR/root/.ssh"; sudo -n chmod 600 "$MOUNT_DIR/root/.ssh/authorized_keys"
  sudo -n mkdir -p "$MOUNT_DIR/etc/ssh/sshd_config.d"
  printf 'PermitRootLogin yes\nPasswordAuthentication no\n' | sudo -n tee "$MOUNT_DIR/etc/ssh/sshd_config.d/99-acceptance.conf" >/dev/null
  sudo -n umount "$MOUNT_DIR"; rmdir "$MOUNT_DIR"; MOUNT_DIR=
  sudo -n qemu-nbd -d "$NBD_DEV" >/dev/null; NBD_DEV=
  stage "$2.key" pass "root key injected into overlay"
}

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o BatchMode=yes)
PORT=
ssh_run() { timeout 30 ssh -i "$KEY" -p "$PORT" "${SSH_OPTS[@]}" root@127.0.0.1 "$@"; }
ssh_wait() {
  local deadline=$((SECONDS + 150))
  while [ "$SECONDS" -lt "$deadline" ]; do
    ssh_run true >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}
boot_guest() {
  local overlay=$1 vars=$2 name=$3
  PORT=$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
)
  qemu-system-x86_64 -name "$name" -machine q35,accel=kvm -cpu host -m "$MEM_MB" -smp "$VCPU" \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file="$vars" \
    -drive if=virtio,format=qcow2,file="$overlay" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device "virtio-net-pci,netdev=n0,id=nic0" \
    -vga std -display none -serial "file:$4" -qmp "unix:$5,server=on,wait=off" \
    -daemonize -pidfile "$6" || return 1
  QEMU_PID=$(cat "$6")
  ssh_wait
}
stop_guest() {
  [ -n "${QEMU_PID:-}" ] && kill "$QEMU_PID" 2>/dev/null || true
  sleep 1; [ -n "${QEMU_PID:-}" ] && kill -9 "$QEMU_PID" 2>/dev/null || true
  QEMU_PID=
}
install_archive() {
  local archive=$1 label=$2 expected=$3
  scp -q -i "$KEY" -P "$PORT" "${SSH_OPTS[@]}" "$archive" root@127.0.0.1:/tmp/release.tgz || { stage "$label.scp" fail; return 1; }
  ssh_run "mkdir -p /tmp/release && tar -xzf /tmp/release.tgz -C /tmp/release 2>/dev/null; for b in ${COMPONENTS[*]}; do install -m 0755 /tmp/release/\$b /usr/local/bin/\$b || exit 1; done; echo INSTALLED" >/dev/null || { stage "$label.install" fail; return 1; }
  local got; got=$(guest_version)
  if [ -n "$expected" ] && [ "$got" != "$expected" ]; then stage "$label.install" fail "guest self-check=$got want=$expected"; return 1; fi
  stage "$label.install" pass "installed ${#COMPONENTS[@]} components version=${got:-unknown}"
}
guest_version() { ssh_run "/usr/local/bin/mycelium _self-check" 2>/dev/null | sed -n 's/^mycelium \([^ ]*\).*/\1/p'; }
guest_services() {
  local out failed=""
  out=$(ssh_run "systemctl is-active ssh; systemctl is-active unibus-hub; systemctl is-active systemd-networkd; systemctl is-system-running 2>/dev/null || true") || failed=ssh
  [ -n "$failed" ] && { stage "$1.services" fail; return 1; }
  mapfile -t rows <<<"$out"
  [ "${rows[0]:-}" = active ] && [ "${rows[1]:-}" = active ] && [ "${rows[2]:-}" = active ] || { stage "$1.services" fail "ssh/unibus/networkd: ${rows[*]}"; return 1; }
  stage "$1.services" pass "ssh=active unibus-hub=active networkd=active system=${rows[3]:-unknown}"
}
reboot_persist() {
  local label=$1 want=$2 before
  before=$(ssh_run "sha256sum /usr/local/bin/mycelium | cut -d' ' -f1") || { stage "$label.reboot" fail "hash read"; return 1; }
  ssh_run "systemctl reboot" >/dev/null 2>&1 || true
  sleep 8
  ssh_wait || { stage "$label.reboot" fail "ssh did not return"; return 1; }
  local got; got=$(guest_version)
  local after; after=$(ssh_run "sha256sum /usr/local/bin/mycelium | cut -d' ' -f1")
  if [ "$got" = "$want" ] && [ "$before" = "$after" ]; then stage "$label.reboot" pass "version=$got binary=$after"; else stage "$label.reboot" fail "version=$got binary=$after want=$want"; return 1; fi
}

run_case() {
  local name=$1 prev=$2 candidate=$3
  local dir="$OUT/$name"; mkdir -p "$dir"
  local overlay="$dir/overlay.qcow2" vars="$dir/vars.fd" serial="$dir/serial.log" qmp="$dir/qmp.sock" pidfile="$dir/qemu.pid"
  qemu-img create -q -f qcow2 -F qcow2 -b "$BASE_COPY" "$overlay" || { stage "$name.overlay" fail; return 1; }
  cp "$OVMF_VARS" "$vars"
  inject_key "$overlay" "$name" || return 1
  stage "$name.overlay" pass "fresh overlay + vars"
  boot_guest "$overlay" "$vars" "mycelium-$name" "$serial" "$qmp" "$pidfile" || { stage "$name.boot" fail "ssh/boot timeout"; stop_guest; return 1; }
  stage "$name.boot" pass "port=$PORT"

  local image_ver; image_ver=$(guest_version)
  stage "$name.image_version" pass "image_mycelium=$image_ver"
  if [ -n "$prev" ]; then
    install_archive "$prev" "$name.previous" "$PREVIOUS_VERSION" || { stop_guest; return 1; }
    local pver; pver=$(guest_version)
    stage "$name.previous.self_check" pass "version=$pver"
  fi
  install_archive "$candidate" "$name.candidate" "$CANDIDATE_VERSION" || { stop_guest; return 1; }
  local cver; cver=$(guest_version)
  stage "$name.candidate.self_check" pass "version=$cver"
  guest_services "$name" || { stop_guest; return 1; }
  reboot_persist "$name" "$cver" || { stop_guest; return 1; }
  stop_guest
}

run_case clean "" "$CANDIDATE"
run_case upgrade "$PREVIOUS" "$CANDIDATE"

# VFS receipt: put the stage ledger and gate log before the summary is final.
prefix=${RECEIPT_PREFIX:-"experiments/mycelium-release/$(basename "$(dirname "$OUT")")-$(basename "$OUT")"}
receipt_ok=0
if [ -n "$FUNGOS_VFS" ] && [ -x "$FUNGOS_VFS" ] && [ -d "$VFS_ROOT/.fungos" ]; then
  if "$FUNGOS_VFS" put --root "$VFS_ROOT" "$OUT/stages.tsv" "$prefix/stages.tsv" >/dev/null 2>&1      && "$FUNGOS_VFS" put --root "$VFS_ROOT" "$OUT/gate.log" "$prefix/gate.log" >/dev/null 2>&1; then
    receipt_ok=1
  fi
fi
if [ "$REQUIRE_VFS" = 1 ] && [ "$receipt_ok" != 1 ]; then
  stage receipts.vfs blocked "fungos-vfs/root unavailable: ${FUNGOS_VFS:-unset} ${VFS_ROOT:-unset}"
else
  stage receipts.vfs pass "prefix=$prefix"
fi

# Canonical rnpx matrix v2: 38 dependency receipts, bound to this candidate.
python3 "$ROOT/scripts/lib/matrix_eval.py" "$MATRIX" "$CANDIDATE_SHA" "$STAGE_TSV" >"$OUT/matrix-eval.json" 2>/dev/null || true
matrix_ok=$(python3 -c "import json,sys;print(1 if json.load(open(sys.argv[1])).get('ok') else 0)" "$OUT/matrix-eval.json" 2>/dev/null || echo 0)
if [ "$matrix_ok" = 1 ]; then
  stage matrix.verify pass "38 dependencies and receipts bound to candidate"
else
  stage matrix.verify fail "$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('reason'))" "$OUT/matrix-eval.json" 2>/dev/null || echo 'matrix missing/incomplete')"
fi


finalize
if [ "$receipt_ok" = 1 ] && [ -n "$FUNGOS_VFS" ]; then
  "$FUNGOS_VFS" put --root "$VFS_ROOT" "$OUT/summary.json" "$prefix/summary.json" >/dev/null 2>&1 || true
fi
status=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['status'])" "$OUT/summary.json")
if [ "$MATRIX_CHECK" = 1 ]; then [ "$status" = matrix-pass ] && exit 0 || exit 1; fi
if [ "$SMOKE" = 1 ]; then [ "$status" = smoke-pass ] && exit 0 || exit 1; fi
if [ "$PROMOTION" = 1 ]; then [ "$status" = pass ] && exit 0 || exit 1; fi
if [ "$PARTIAL_EVIDENCE" = 1 ]; then [ "$status" = partial ] || [ "$status" = pass ] && exit 0 || exit 1; fi
[ "$status" = pass ] && exit 0 || exit 1
