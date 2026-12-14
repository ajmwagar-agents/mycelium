#!/bin/sh
# Is this host ready to run Prometheus for Soil metrics? Reads only.
set -eu
fail() { echo "check: $*" >&2; exit 1; }

[ -n "${MYCELIUM_MANAGED_DIR:-}" ] || fail "run me through: mycelium managed plan prometheus-ha"
command -v curl >/dev/null 2>&1 || fail "curl is required to verify the query API"
command -v tar >/dev/null 2>&1 || fail "tar is required to unpack the upstream release"
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 \
    || fail "sha256sum or shasum is required to verify the download"

listen=${PROMETHEUS_LISTEN:-127.0.0.1:9090}
case "$listen" in
    127.0.0.1:*|\[::1\]:*|localhost:*) ;;
    *) fail "PROMETHEUS_LISTEN=$listen is not loopback; this recipe never exposes the query API publicly" ;;
esac

avail=$(df -Pk "${MYCELIUM_MANAGED_STATE:-$HOME}" | awk 'NR==2 {print $4}')
[ "${avail:-0}" -ge 2097152 ] || fail "need at least 2 GiB free for the TSDB and release unpack"

if ! command -v prometheus >/dev/null 2>&1; then
    echo "check: prometheus is not installed; install will fetch the pinned upstream release" >&2
fi
if ! command -v mycelium-lease >/dev/null 2>&1; then
    echo "check: warning: mycelium-lease is missing; discovery will stay empty" >&2
fi
echo "check: ok ($listen, ${avail} KiB free)"
