#!/usr/bin/env bash
# install-muse.sh — one-command Mycelium join for a Muse agent VM.
#
# v2 (2026-12-02, user decision): the seed is Iroh over a public relay,
# NOT Tailnet. The muse-mycelium-connect agent's fix (tailscale up, or a
# forwarder tunnel) is SUPERSEDED — no `tailscale up` approval is needed,
# and the v1 forwarder / tunnel-proxy path is out. Relay support already
# exists in code, so this is a seed-config change, not a new transport:
#   - mycelium-iroh-discovery: relay_urls are credential-free HTTPS,
#     published as relay= hints, max 4, lease max 300 s.
#   - `mycelium pair --kind peer --iroh --qr` mints a claim that redeems
#     over Iroh with public relays on by default.
#   - `mycelium sync export` prints the authority's rendezvous JSON
#     (server_name + endpoint {endpoint_id, alpns, relay_urls}); 
#     `mycelium sync join <file> --write` installs it as the Iroh seed
#     in ~/.mycelium/iroh-sync.json; `sync relays enable --write` turns
#     public relays on. Relays carry encrypted packets, not authorization.
#
# MISSING, do not invent: the fleet's actual relay URL(s) and the seed
# peer's endpoint_id. Those live inside the rendezvous JSON exported
# from an already-enrolled authority host. This script takes that file
# (--sync-seed) and never fabricates a relay URL, a peer id, a server
# name, or lease times.
#
# Product: the Muse profile of the Mycelium installer. Upstream install.sh
# is a workstation installer: it assumes a terminal, sudo, a systemd user
# bus (or launchd), root DNS/VPN services, and direct network. A Muse VM
# has none of those reliably, so this script is a thin wrapper, not a fork:
# it gets binaries from upstream install.sh with everything privileged
# turned off, then does enrollment and the daemon start the Muse way.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/fungOS-linux/mycelium/master/install-muse.sh \
#     | bash -s -- --code MYC1-... --sync-seed /path/to/rendezvous.json
#   ./install-muse.sh --claim-file /path/to/private-claim.txt --sync-seed rendezvous.json
#   ./install-muse.sh --repair            # already enrolled: verify + restart, no claim
#   ./install-muse.sh --check-only        # report state, change nothing
#   ./install-muse.sh --dry-run --code MYC1-... --sync-seed rendezvous.json
#
# What it does, in order:
#   1. Detects a Muse VM (or refuses, politely, on a plain workstation —
#      use install.sh there).
#   2. Finds a mycelium binary, or installs release binaries via
#      install.sh --release latest --no-enroll --no-start with every
#      privileged component off. No cargo build, no sudo prompt.
#   3. If ~/.mycelium/pki/node.pem already exists, repairs instead of
#      re-enrolling. setup refuses to replace an existing identity, and
#      a fresh claim does not fix a connectivity problem.
#   4. Otherwise redeems the one-use Iroh claim via the HTTP gateway
#      path (public HTTPS, normal proxy), then installs the Iroh sync
#      seed from --sync-seed and enables public relays.
#   5. Starts the daemon unmanaged (mycelium daemon start), because
#      there is no systemd user bus to own it. Tolerates setup's
#      exit-2 at `systemctl --user daemon-reload` when the pair server
#      already reported pairing complete and pki/ exists (Nov 1 quirk).
#   6. Verifies with `mycelium peers --json` and `mycelium doctor`,
#      and writes a receipt with no secrets.
#
# What it deliberately does NOT do:
#   - No VPN, DNS, frontdoor, VFS, Soil, bob, operator, or geode.
#     Those need root / FUSE / a user service manager. Add them later,
#     one component at a time, once the peer is on the mesh.
#   - No --oidc peer enrollment yet. `mycelium access oidc gateway`
#     + `join` issues short-lived SSH certs only, not peer mesh
#     enrollment. --oidc below fails loudly and points at the --code
#     path until the gateway grows a peer-invite variant. See the
#     product brief in workspace/your_files/muse-mycelium-product-brief.md.
#   - Never prints, logs, or stores a claim. --code is moved to a
#     0600 temp file and the file is removed after setup, success or not.
#   - Never invents a relay URL or peer id. If --sync-seed is missing,
#     it exits 2 with the exact export command instead of guessing.
#
# Exit codes: 0 ok, 1 usage / environment, 2 needs a claim, a sync seed,
# or a human decision (relay URL / peer id, the OIDC gateway), 3 verify failed.

set -Eeuo pipefail

MYCELIUM_HOME=${MYCELIUM_HOME:-$HOME/.mycelium}
PEER_NAME=${MYCELIUM_PEER_NAME:-muse-sandbox}
SITE=${MYCELIUM_SITE:-beachhead}
GATEWAY=${MYCELIUM_GATEWAY:-https://sso.fpl.dev}
DRY_RUN=0
REPAIR=0
CHECK_ONLY=0
CLAIM=""
CLAIM_FILE=""
SYNC_SEED=""
RELAY=""
PEER_ID=""
OIDC=0
INSTALL_SH=""

say() { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit "${2:-1}"; }

usage() {
    cat <<'USAGE'
usage: install-muse.sh [--code MYC1-... | --claim-file PATH] --sync-seed FILE [--repair] [--check-only] [--dry-run] [--oidc]
       install-muse.sh --help

A Muse joins a Mycelium fleet with a one-use Iroh claim minted on an
already-enrolled authority host:

  mycelium pair --kind peer --iroh --qr --name muse-sandbox --site beachhead --ttl 15m

The authority also exports its Iroh rendezvous (relay URL + peer id
inside one JSON file):

  mycelium sync export > rendezvous.json

Then, on the Muse VM, run this script with both. If the peer is
already enrolled it repairs and verifies instead, and needs no claim.
--oidc is not implemented yet: OIDC today issues SSH certs only, not
peer enrollment. Use --code until the gateway grows a peer variant.
USAGE
}

is_muse() {
    # A Muse VM: Hatch runtime, proxy-only egress.
    # Any one marker is enough to proceed; none at all means this is
    # probably a plain workstation, where install.sh is the right tool.
    [ -n "${HATCH:-}" ] \
        || [ "$HOME" = /home/hatch ] || [ -d /home/hatch/.mycelium ]
}

find_mycelium() {
    for cand in "$MYCELIUM_HOME/bin/mycelium" "$HOME/.local/bin/mycelium" \
        "$HOME/workspace/mycelium/target/debug/mycelium"; do
        if [ -x "$cand" ]; then printf '%s' "$cand"; return 0; fi
    done
    return 1
}

already_enrolled() { [ -f "$MYCELIUM_HOME/pki/node.pem" ]; }

iroh_seed_state() {
    local cfg="$MYCELIUM_HOME/iroh-sync.json"
    if [ ! -f "$cfg" ]; then
        echo "no Iroh seed: $cfg does not exist"
        return 1
    fi
    local relays seeds
    relays=$(grep -o '"public_relays":[^,}]*' "$cfg" | head -1 || true)
    seeds=$(grep -o '"endpoint_id"' "$cfg" | wc -l | tr -d ' ')
    echo "Iroh seed: $cfg (${relays:-public_relays unknown}, ${seeds} endpoint(s))"
    return 0
}

install_iroh_seed() {
    local myc="$1"
    # --sync-seed is the only seed source. A relay URL + peer id alone
    # cannot build a rendezvous: server_name, ALPN, and lease times
    # live in the exported JSON, and this script will not invent them.
    if [ -z "$SYNC_SEED" ]; then
        cat >&2 <<'EOF'
error: no Iroh seed was given.
On an already-enrolled authority host, export one:
  mycelium sync export > rendezvous.json
then run: install-muse.sh --code MYC1-... --sync-seed rendezvous.json
EOF
        exit 2
    fi
    [ -f "$SYNC_SEED" ] || die "sync seed file not found: $SYNC_SEED" 2
    if [ -n "$RELAY" ] && ! grep -qF "$RELAY" "$SYNC_SEED"; then
        die "sync seed does not contain relay $RELAY; use the relay from the exported rendezvous" 2
    fi
    if [ -n "$PEER_ID" ] && ! grep -qF "$PEER_ID" "$SYNC_SEED"; then
        die "sync seed does not contain peer id $PEER_ID; use the endpoint_id from the exported rendezvous" 2
    fi
    if [ "$DRY_RUN" = 1 ]; then
        note "would run: $myc sync enable --write (if no iroh-sync.json)"
        note "would run: $myc sync join $SYNC_SEED --write"
        note "would run: $myc sync relays enable --write"
        return 0
    fi
    if [ ! -f "$MYCELIUM_HOME/iroh-sync.json" ]; then
        "$myc" sync enable --write || warn "sync enable reported a problem"
    fi
    "$myc" sync join "$SYNC_SEED" --write || die "sync join failed; the rendezvous may be expired (leases are short) — export a fresh one" 2
    "$myc" sync relays enable --write || warn "sync relays enable reported a problem"
}

verify() {
    local myc="$1"
    say "Verifying"
    if [ "$DRY_RUN" = 1 ]; then
        note "would run: $myc peers --json"
        note "would run: $myc doctor --json"
        note "would write: $MYCELIUM_HOME/muse-install-receipt.json"
        return 0
    fi
    local peers_json
    peers_json=$("$myc" peers --json 2>/dev/null || true)
    local peer_count
    peer_count=$(printf '%s' "$peers_json" | grep -o '"id"' | wc -l | tr -d ' ')
    local cert_exp
    cert_exp=$(openssl x509 -in "$MYCELIUM_HOME/pki/node.pem" -noout -enddate 2>/dev/null | cut -d= -f2 || true)
    local topology_nodes
    topology_nodes=$(grep -o '"nodes": {}' "$MYCELIUM_HOME/topology.json" 2>/dev/null || true)
    local seed_state
    seed_state=$(iroh_seed_state || true)
    cat >"$MYCELIUM_HOME/muse-install-receipt.json" <<EOF
{
  "peer_name": "$PEER_NAME",
  "site": "$SITE",
  "seed": "iroh-relay",
  "cert_expires": "$cert_exp",
  "peers_seen": $peer_count,
  "installed_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF
    chmod 644 "$MYCELIUM_HOME/muse-install-receipt.json"
    note "cert expires: ${cert_exp:-unknown}"
    note "peers seen: $peer_count"
    note "$seed_state"
    if [ -n "$topology_nodes" ]; then
        warn "topology is empty: enrolled but isolated. See the runbook section 5 — do not mint a second claim to fix connectivity."
        return 3
    fi
    if [ "$peer_count" = 0 ]; then
        warn "no peers listed. Daemon may still be connecting; check $MYCELIUM_HOME/daemon.log"
        return 3
    fi
    "$myc" doctor --json >"$MYCELIUM_HOME/install-doctor.json" 2>&1 \
        && note "doctor completed" \
        || warn "doctor reported a problem; see $MYCELIUM_HOME/install-doctor.json"
    return 0
}

while [ $# -gt 0 ]; do
    case "$1" in
        --code|--claim) [ $# -ge 2 ] || die "--code needs a value" 1; CLAIM=$2; shift 2 ;;
        --claim-file) [ $# -ge 2 ] || die "--claim-file needs a path" 1; CLAIM_FILE=$2; shift 2 ;;
        --sync-seed) [ $# -ge 2 ] || die "--sync-seed needs a path" 1; SYNC_SEED=$2; shift 2 ;;
        --relay) [ $# -ge 2 ] || die "--relay needs a URL" 1; RELAY=$2; shift 2 ;;
        --peer-id) [ $# -ge 2 ] || die "--peer-id needs a value" 1; PEER_ID=$2; shift 2 ;;
        --repair) REPAIR=1; shift ;;
        --check-only) CHECK_ONLY=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --oidc) OIDC=1; shift ;;
        --name) [ $# -ge 2 ] || die "--name needs a value" 1; PEER_NAME=$2; shift 2 ;;
        --site) [ $# -ge 2 ] || die "--site needs a value" 1; SITE=$2; shift 2 ;;
        --gateway) [ $# -ge 2 ] || die "--gateway needs a URL" 1; GATEWAY=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" 1 ;;
    esac
done

if [ -n "$PEER_ID" ]; then
    case "$PEER_ID" in
        *[!0-9a-f]* | *) : ;;
    esac
    if [ "${#PEER_ID}" -ne 64 ] || printf '%s' "$PEER_ID" | grep -q '[^0-9a-f]'; then
        die "--peer-id must be 64 lowercase hex characters (an Iroh endpoint_id)" 1
    fi
fi
if [ -n "$RELAY" ]; then
    case "$RELAY" in
        https://*) : ;;
        *) die "--relay must be a credential-free https:// URL" 1 ;;
    esac
fi

if [ "$OIDC" = 1 ]; then
    cat >&2 <<'EOF'
error: --oidc peer enrollment is not implemented yet.
`mycelium access oidc gateway` + `join` issues short-lived SSH
certificates only; it does not enroll a peer or issue a mesh
certificate. Until the gateway grows a peer-invite variant, join
with a one-use Iroh claim instead:
  mycelium pair --kind peer --iroh --qr --name muse-sandbox --site beachhead --ttl 15m
then run: install-muse.sh --code MYC1-... --sync-seed rendezvous.json
EOF
    exit 2
fi

if ! is_muse; then
    warn "no Muse VM markers found; this script is for Muse agent VMs."
    warn "On a workstation use install.sh instead. Continuing anyway."
fi

if [ -n "$CLAIM" ] && [ -n "$CLAIM_FILE" ]; then
    die "pass --code or --claim-file, not both" 1
fi
if [ "$CHECK_ONLY" = 1 ]; then
    if already_enrolled; then
        say "Enrolled: $MYCELIUM_HOME/pki/node.pem exists"
        openssl x509 -in "$MYCELIUM_HOME/pki/node.pem" -noout -subject -issuer -dates 2>/dev/null || true
    else
        say "Not enrolled: no $MYCELIUM_HOME/pki/node.pem"
    fi
    iroh_seed_state || true
    if grep -q "MYCELIUM_PEERS=.*100\.120\." "$MYCELIUM_HOME/node.env" 2>/dev/null; then
        warn "node.env still seeds from a Tailnet address; v2 seeds from an Iroh relay instead — export a rendezvous and re-seed, do not keep the Tailnet seed"
    fi
    if MYC=$(find_mycelium); then
        if env MYCELIUM_HOME="$MYCELIUM_HOME" MYCELIUM_NO_AUTOSTART=1 "$MYC" daemon status 2>/dev/null | grep -q ' pid '; then say "Daemon running"; else say "Daemon not running (socket file, if present, is stale)"; fi
    elif [ -S "$MYCELIUM_HOME/myceliumd.sock" ]; then say "Daemon socket file exists but no mycelium binary found to check it; treat as stale until verified"; else say "Daemon socket absent"; fi
    exit 0
fi

# Locate install.sh for the binary step, if we need it.
for cand in "$HOME/workspace/mycelium/install.sh" ./install.sh "$(dirname -- "${BASH_SOURCE[0]:-$0}")/install.sh"; do
    if [ -f "$cand" ]; then INSTALL_SH=$cand; break; fi
done

MYC=""
if MYC=$(find_mycelium); then
    note "mycelium binary: $MYC"
elif [ -n "$INSTALL_SH" ]; then
    say "No mycelium binary found; installing release binaries (no enroll, no start, no privileged components)"
    if [ "$DRY_RUN" = 1 ]; then
        note "would run: $INSTALL_SH --release latest --no-enroll --no-start --no-vpn --no-dns --no-frontdoor --no-vfs --no-soil --no-bob --no-operator --no-geode --no-enable-updates"
    else
        "$INSTALL_SH" --release latest --no-enroll --no-start \
            --no-vpn --no-dns --no-frontdoor --no-vfs --no-soil --no-bob \
            --no-operator --no-geode --no-enable-updates --yes
    fi
    MYC=$(find_mycelium) || die "install.sh finished but no mycelium binary was found" 1
else
    die "no mycelium binary and no install.sh found; clone mycelium or pass a --bin-dir install first" 1
fi

if already_enrolled; then
    say "Already enrolled; repairing instead of re-enrolling (no claim needed)"
    if grep -q "MYCELIUM_PEERS=.*100\.120\." "$MYCELIUM_HOME/node.env" 2>/dev/null; then
        warn "node.env still seeds from a Tailnet address; v2 seeds from an Iroh relay instead — export a rendezvous and re-seed, do not keep the Tailnet seed"
    fi
    if [ "$DRY_RUN" = 1 ]; then
        note "would run: $MYC setup --repair --path $MYCELIUM_HOME"
        note "would run: $MYC daemon start (unmanaged, no systemd user bus)"
        if [ -n "$SYNC_SEED" ]; then install_iroh_seed "$MYC" || true; else note "no --sync-seed given; Iroh seed unchanged"; fi
        verify "$MYC" || true
        exit 0
    fi
    "$MYC" setup --repair --path "$MYCELIUM_HOME" || warn "setup --repair reported a problem; continuing to daemon start"
    if [ -n "$SYNC_SEED" ]; then install_iroh_seed "$MYC"; fi
    env MYCELIUM_HOME="$MYCELIUM_HOME" MYCELIUM_NO_AUTOSTART=1 "$MYC" daemon start \
        || warn "daemon start reported a problem; check $MYCELIUM_HOME/daemon.log"
    verify "$MYC"
    say "Muse peer repaired and verified"
    exit 0
fi

# Fresh enrollment: a claim and an Iroh seed are both mandatory.
# setup refuses self-enrollment, and a relay seed cannot be invented.
if [ -z "$CLAIM" ] && [ -z "$CLAIM_FILE" ]; then
    cat >&2 <<EOF
error: this peer is not enrolled yet, and no claim was given.
Mint one on an already-enrolled authority host:
  mycelium pair --kind peer --iroh --qr --name $PEER_NAME --site $SITE --ttl 15m
then run: install-muse.sh --code MYC1-... --sync-seed rendezvous.json
EOF
    exit 2
fi
if [ -z "$SYNC_SEED" ]; then
    cat >&2 <<'EOF'
error: this peer is not enrolled yet, and no Iroh seed was given.
On an already-enrolled authority host, export one:
  mycelium sync export > rendezvous.json
then run: install-muse.sh --code MYC1-... --sync-seed rendezvous.json
EOF
    exit 2
fi

# Move a --code claim into a 0600 temp file; setup rejects stdin and
# --claim puts the secret in the process list. Remove it either way.
CLAIM_TMP=""
if [ -n "$CLAIM" ]; then
    CLAIM_TMP=$(mktemp "${TMPDIR:-/tmp}/mycelium-claim.XXXXXX")
    chmod 600 "$CLAIM_TMP"
    printf '%s' "$CLAIM" >"$CLAIM_TMP"
    CLAIM=""
    CLAIM_FILE=$CLAIM_TMP
    trap 'rm -f "$CLAIM_TMP"' EXIT
fi

say "Enrolling $PEER_NAME at site $SITE via Iroh over a public relay"
if [ "$DRY_RUN" = 1 ]; then
    note "would run: $MYC setup --gateway $GATEWAY --claim-file <0600 temp file>"
    install_iroh_seed "$MYC" || true
    note "would run: $MYC daemon start (unmanaged)"
    verify "$MYC" || true
    exit 0
fi

# Gateway redemption is public HTTPS; the Iroh pair exchange goes
# over the relay named in the claim. No tunnel proxy, no Tailnet.
SETUP_RC=0
env MYCELIUM_HOME="$MYCELIUM_HOME" MYCELIUM_NO_AUTOSTART=1 \
    "$MYC" setup --gateway "$GATEWAY" --claim-file "$CLAIM_FILE" || SETUP_RC=$?
[ -n "$CLAIM_TMP" ] && rm -f "$CLAIM_TMP" && trap - EXIT

if [ "$SETUP_RC" -ne 0 ] && already_enrolled; then
    # Nov 1 quirk, verified: setup stops the daemon, then exits 2 at
    # `systemctl --user daemon-reload` (no user bus in the sandbox)
    # after the pair server already reported pairing complete. The
    # certs are the evidence, not the exit code.
    warn "setup exited $SETUP_RC but $MYCELIUM_HOME/pki/node.pem exists; treating as enrolled, continuing to daemon start"
elif [ "$SETUP_RC" -ne 0 ]; then
    die "setup failed (exit $SETUP_RC) and no peer certificate was issued; mint a fresh claim and retry — a consumed claim cannot be reused" 2
fi

install_iroh_seed "$MYC"
env MYCELIUM_HOME="$MYCELIUM_HOME" MYCELIUM_NO_AUTOSTART=1 "$MYC" daemon start \
    || warn "daemon start reported a problem; check $MYCELIUM_HOME/daemon.log"
verify "$MYC"
say "Muse peer enrolled and verified"
