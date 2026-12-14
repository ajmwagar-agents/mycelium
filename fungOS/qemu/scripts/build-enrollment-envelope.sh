#!/bin/sh
# Build a bounded, test-only fungOS QEMU enrollment envelope.
#
# The envelope is a small ext4 image labelled FUNGOS_CLAIM. It carries a
# short-lived single-use Mycelium peer claim plus non-secret binding metadata:
#
#   enrollment.env : schema, mode, peer/site, instance id, authority, CA pin,
#                    claim digest, expiry
#   claim          : the MYC1 peer claim (mode 0600)
#   first-contact.env : PROFILE=fungos-qemu
#
# The matching guest scripts refuse legacy claim-only media, a different
# instance, a tampered claim, an expired envelope, a non-peer claim, a different
# authority, or an enrollment CA that does not match the pin.
set -eu

usage() {
    cat >&2 <<'EOF'
usage: build-enrollment-envelope.sh \
  --claim FILE --output IMAGE \
  --instance-id ID --authority URL --ca PEM \
  --peer-name NAME --site SITE \
  [--peers seed[,seed...]] \
  [--expires-at EPOCH] [--profile fungos-qemu]

The claim must be a single-use MYC1 peer claim minted for --peer-name by the
authority at --authority. --ca is the authority's ca.pem; the guest pins its
SHA-256 and preflights /v1/enrollment/ca before transmitting the claim/CSR.
--peers is the real seed list written only after the CA pin is verified; the
invitation itself should carry a blackhole seed so membership is not activated
early. The output must not already exist.
EOF
    exit 2
}

claim=
output=
instance_id=
authority=
ca=
peer_name=
site=
peers=
expires_at=
profile=fungos-qemu

while [ "$#" -gt 0 ]; do
    case "$1" in
        --claim) claim=${2:-}; shift 2 ;;
        --output) output=${2:-}; shift 2 ;;
        --instance-id) instance_id=${2:-}; shift 2 ;;
        --authority) authority=${2:-}; shift 2 ;;
        --ca) ca=${2:-}; shift 2 ;;
        --peer-name) peer_name=${2:-}; shift 2 ;;
        --site) site=${2:-}; shift 2 ;;
        --peers) peers=${2:-}; shift 2 ;;
        --expires-at) expires_at=${2:-}; shift 2 ;;
        --profile) profile=${2:-}; shift 2 ;;
        *) usage ;;
    esac
done

[ -n "$claim" ] && [ -n "$output" ] && [ -n "$instance_id" ] \
    && [ -n "$authority" ] && [ -n "$ca" ] && [ -n "$peer_name" ] && [ -n "$site" ] \
    || usage

[ -r "$claim" ] || { echo "claim file is not readable: $claim" >&2; exit 1; }
[ -r "$ca" ] || { echo "authority CA is not readable: $ca" >&2; exit 1; }
[ "$profile" = "fungos-qemu" ] || { echo "unsupported profile: $profile" >&2; exit 1; }
command -v mkfs.ext4 >/dev/null || { echo "mkfs.ext4 is required" >&2; exit 1; }

valid_label() {
    [ -n "$1" ] && [ "${#1}" -le 128 ] || return 1
    case "$1" in *[!A-Za-z0-9._+-]*) return 1 ;; esac
    return 0
}
valid_instance_id() {
    [ -n "$1" ] && [ "${#1}" -le 128 ] || return 1
    case "$1" in
        *[!A-Za-z0-9._:-]*) return 1 ;;
        None|"Not Settable"|00000000-0000-0000-0000-000000000000) return 1 ;;
    esac
    return 0
}
valid_authority() {
    case "$1" in http://?*|https://?*) ;; *) return 1 ;; esac
    case "$1" in *[[:space:]]*) return 1 ;; esac
    return 0
}
valid_sha256() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9a-fA-F]*) return 1 ;; esac
    return 0
}

valid_label "$peer_name" || { echo "unsafe peer name: $peer_name" >&2; exit 1; }
valid_label "$site" || { echo "unsafe site: $site" >&2; exit 1; }
valid_instance_id "$instance_id" || { echo "invalid instance id: $instance_id" >&2; exit 1; }
valid_authority "$authority" || { echo "invalid authority URL: $authority" >&2; exit 1; }
if [ -n "$peers" ]; then
    case "$peers" in *[[:space:]]*) echo "peer seed list contains whitespace" >&2; exit 1 ;; esac
fi

# Decode the MYC1 claim (hex-encoded compact JSON) without adding a host
# dependency. The claim is small and bounded by the same 4096-byte limit the
# guest applies.
hex_decode() {
    hex=$1
    [ $(( ${#hex} % 2 )) -eq 0 ] || return 1
    out=
    while [ -n "$hex" ]; do
        pair=${hex%"${hex#??}"}
        case "$pair" in *[!0-9a-fA-F]*) return 1 ;; esac
        byte=$(printf '%d' "0x$pair") || return 1
        out="$out$(printf "\\$(printf '%03o' "$byte")")"
        hex=${hex#??}
    done
    printf '%s' "$out"
}

claim_compact=$(tr -d '\n' < "$claim")
case "$claim_compact" in
    MYC1-?*) ;;
    *) echo "not a MYC1 claim: $claim" >&2; exit 1 ;;
esac
[ "${#claim_compact}" -le 4096 ] || { echo "claim exceeds 4096 bytes" >&2; exit 1; }
if printf '%s' "$claim_compact" | grep -q '[[:space:]]'; then
    echo "claim contains embedded whitespace" >&2
    exit 1
fi

decoded=$(hex_decode "${claim_compact#MYC1-}") || {
    echo "claim is not valid hex" >&2
    exit 1
}
printf '%s' "$decoded" | grep -Fq "\"endpoint\":\"$authority\"" || {
    echo "claim endpoint does not match --authority" >&2
    exit 1
}
printf '%s' "$decoded" | grep -Fq "\"name\":\"$peer_name\"" || {
    echo "claim name does not match --peer-name" >&2
    exit 1
}
printf '%s' "$decoded" | grep -Fq '"kind":"peer"' || {
    echo "claim is not a peer invitation" >&2
    exit 1
}

now=$(date +%s)
if [ -z "$expires_at" ]; then
    expires_at=$((now + 900))
fi
case "$expires_at" in
    ''|*[!0-9]*) echo "invalid --expires-at: $expires_at" >&2; exit 1 ;;
esac
[ "$expires_at" -gt "$now" ] || { echo "envelope expiry is not in the future" >&2; exit 1; }

ca_sha256=$(sha256sum "$ca" | awk '{ print $1 }')
claim_sha256=$(sha256sum "$claim" | awk '{ print $1 }')
valid_sha256 "$ca_sha256" && valid_sha256 "$claim_sha256" || {
    echo "failed to compute envelope digests" >&2
    exit 1
}

work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT INT TERM
umask 077
install -m 0600 "$claim" "$work_dir/claim"
install -m 0644 "$ca" "$work_dir/ca.pem"
cat > "$work_dir/enrollment.env" <<EOF
SCHEMA=2
MODE=test-only
PROFILE=$profile
PEER_NAME=$peer_name
SITE=$site
INSTANCE_ID=$instance_id
AUTHORITY=$authority
CA_SHA256=$ca_sha256
CLAIM_SHA256=$claim_sha256
PEERS=$peers
PREFLIGHT=/v1/enrollment/ca
ISSUED_AT=$now
EXPIRES_AT=$expires_at
EOF
chmod 0600 "$work_dir/enrollment.env"
printf 'PROFILE=%s\n' "$profile" > "$work_dir/first-contact.env"
chmod 0600 "$work_dir/first-contact.env"

mkdir -p "$(dirname "$output")"
[ ! -e "$output" ] || { echo "refusing existing envelope: $output" >&2; exit 1; }
truncate -s 8M "$output"
mkfs.ext4 -q -F -L FUNGOS_CLAIM -d "$work_dir" "$output"
chmod 0600 "$output"

echo "built test-only fungOS enrollment envelope $output"
echo "instance=$instance_id peer=$peer_name site=$site authority=$authority"
echo "ca_sha256=$ca_sha256 claim_sha256=$claim_sha256 expires_at=$expires_at"
