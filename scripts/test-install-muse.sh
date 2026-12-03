#!/usr/bin/env bash
# Tests for install-muse.sh v2 (Iroh relay seed, not Tailnet):
# dry-run only, no enrollment, no claim consumed, no seed invented.
# Run: scripts/test-install-muse.sh
set -Eeuo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/install-muse.sh"

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
ok() { printf 'ok - %s\n' "$1"; }

[ -x "$SCRIPT" ] || fail "install-muse.sh is not executable"
bash -n "$SCRIPT" || fail "install-muse.sh has a syntax error"
ok "syntax"

# v2 must not seed from Tailnet anywhere in the script: no Tailnet
# address, no tunnel proxy, no proxy port. The words "Tailnet" /
# "tailscale" may still appear in the superseded-note comments.
if grep -q "100\.120\.\|tunnel_proxy\|:3130" "$SCRIPT"; then
    fail "install-muse.sh v2 still references Tailnet / tunnel proxy"
fi
ok "no Tailnet / tunnel-proxy references in v2"

"$SCRIPT" --help >/dev/null || fail "--help failed"
ok "--help"

# A fake rendezvous: only its presence and contents are checked in
# dry-run; no real relay or peer id is claimed here.
SEED=$(mktemp "${TMPDIR:-/tmp}/mycelium-rendezvous.XXXXXX.json")
trap 'rm -f "$SEED"' EXIT
printf '{"server_name":"peer.test","endpoint":{"endpoint_id":"%s","relay_urls":["https://relay.example/"]}}' "$(printf 'a%.0s' {1..64})" >"$SEED"

# Already-enrolled peer in this sandbox: repair is a dry-run plan,
# and a --code passed in that state must be ignored, not consumed.
"$SCRIPT" --dry-run --repair >/dev/null || fail "--dry-run --repair failed"
ok "--dry-run --repair"

out=$("$SCRIPT" --dry-run --code MYC1-TEST --sync-seed "$SEED" 2>&1)
printf '%s' "$out" | grep -q "Already enrolled" || fail "--code on an enrolled peer did not take the repair path"
printf '%s' "$out" | grep -q "MYC1-TEST" && fail "dry run echoed the claim"
ok "--dry-run --code on an enrolled peer ignores the claim"

# Fresh peer, temporary home: enrollment path in dry-run, no real redeem.
FRESH=$(mktemp -d "${TMPDIR:-/tmp}/mycelium-install-muse.XXXXXX")
trap 'rm -rf "$FRESH"' EXIT
out=$(MYCELIUM_HOME="$FRESH" "$SCRIPT" --dry-run --code MYC1-TEST --sync-seed "$SEED" 2>&1)
printf '%s' "$out" | grep -q "Enrolling" || fail "fresh dry run did not take the enrollment path"
printf '%s' "$out" | grep -q "MYC1-TEST" && fail "dry run echoed the claim"
printf '%s' "$out" | grep -q "sync join" || fail "fresh dry run did not plan the Iroh seed install"
ok "fresh-peer dry run with Iroh seed, claim redacted"

# Fresh peer, no claim: exit 2 with the Iroh mint command, nothing changed.
if MYCELIUM_HOME="$FRESH" "$SCRIPT" --dry-run --sync-seed "$SEED" 2>/tmp/muse-test-err; then
    fail "fresh peer without a claim should exit non-zero"
fi
grep -q "pair --kind peer --iroh" /tmp/muse-test-err || fail "no-claim error did not print the Iroh mint command"
ok "fresh peer without a claim exits 2 with the Iroh mint command"

# Fresh peer, claim but no seed: exit 2 with the export command.
if MYCELIUM_HOME="$FRESH" "$SCRIPT" --dry-run --code MYC1-TEST 2>/tmp/muse-test-err2; then
    fail "fresh peer without a seed should exit non-zero"
fi
grep -q "sync export" /tmp/muse-test-err2 || fail "no-seed error did not print the export command"
ok "fresh peer without a seed exits 2 with the export command"

# Bad relay / peer-id values are rejected, not invented around.
if "$SCRIPT" --dry-run --relay "http://relay.example/" --code MYC1-TEST --sync-seed "$SEED" 2>/dev/null; then
    fail "non-https relay should be rejected"
fi
if "$SCRIPT" --dry-run --peer-id "not-hex" --code MYC1-TEST --sync-seed "$SEED" 2>/dev/null; then
    fail "non-hex peer id should be rejected"
fi
ok "--relay / --peer-id validation"

# OIDC peer enrollment is a stub until the gateway grows it.
if "$SCRIPT" --oidc 2>/dev/null; then
    fail "--oidc should exit non-zero while unimplemented"
fi
ok "--oidc fails loudly while unimplemented"

# check-only must not change anything.
"$SCRIPT" --check-only >/dev/null || fail "--check-only failed"
ok "--check-only"

printf 'all install-muse tests passed\n'
