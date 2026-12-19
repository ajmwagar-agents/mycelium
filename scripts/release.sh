#!/usr/bin/env bash
# Build and publish Mycelium releases without GitHub Actions.
#
# The script is intentionally a host-side release tool: it builds the
# workspace, signs what it can, writes a GitHub release, and can optionally
# publish the signed release set to the mesh. A timer or a person can run it;
# no workflow file is required.
set -Eeuo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

VERSION=
CHANNEL=${MYCELIUM_RELEASE_CHANNEL:-canary}
MANIFEST_SIGNING_KEY=${MYCELIUM_RELEASE_SSH_KEY:-}
TARGETS=()
OUT=${MYCELIUM_RELEASE_DIR:-$ROOT/dist/releases}
PUBLISH=0
DRY_RUN=0
ALLOW_DIRTY=0
REBUILD=0
ALLOW_VERSION_DRIFT=0
CLOBBER=0
DRAFT=0
MESH=0
FROM_TAG=
WATCH=0
WATCH_ONCE=0
INTERVAL=${MYCELIUM_RELEASE_INTERVAL:-300}
NOTES=
GH_REPO=${GH_REPO:-}
SIGNING_KEY=${MYCELIUM_RELEASE_SIGNING_KEY:-}
APPLE_IDENTITY=${APPLE_SIGNING_IDENTITY:-}
REMOTE_HOST=${MYCELIUM_RELEASE_REMOTE_HOST:-}
REMOTE_MAC_HOST=${MYCELIUM_RELEASE_REMOTE_MAC_HOST:-}
REMOTE_CLEAN=0
REMOTE_SESSION_PREFIX=${MYCELIUM_RELEASE_SESSION_PREFIX:-mycelium-release}
FPL_BOB=${MYCELIUM_RELEASE_FPL_BOB:-fpl-bob}
# Full-slice QEMU acceptance is required before a release or mesh promotion.
# The image is a verified self-booting fungOS qcow2; acceptance never publishes.
QEMU_IMAGE=${MYCELIUM_QEMU_IMAGE:-}
QEMU_IMAGE_SHA=${MYCELIUM_QEMU_IMAGE_SHA256:-}
QEMU_PREVIOUS=${MYCELIUM_QEMU_PREVIOUS:-}
QEMU_PREVIOUS_SHA=${MYCELIUM_QEMU_PREVIOUS_SHA256:-}
QEMU_ACCEPTANCE_OUT=${MYCELIUM_QEMU_ACCEPTANCE_OUT:-}
QEMU_MATRIX=${MYCELIUM_QEMU_MATRIX:-}
QEMU_REQUIRE_VFS=${MYCELIUM_QEMU_REQUIRE_VFS:-1}
# One target dir per machine, not per checkout. A release build of this
# workspace is several gigabytes, and one per worktree fills a disk long before
# it runs out of source - the same rule soil's README states for its hosts.
# `CARGO_TARGET_DIR` wins when the caller already chose one.
if [ -z "${CARGO_TARGET_DIR:-}" ]; then
    if [ "$(uname -s)" = Darwin ]; then
        CARGO_TARGET_DIR="$HOME/Library/Caches/mycelium/cargo-target"
    else
        CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/mycelium/cargo-target"
    fi
fi
export CARGO_TARGET_DIR
export CARGO_INCREMENTAL=0
# Build through bob's wrapper when nothing else has claimed it: `bob-rustc`
# fails open to a plain compile and puts every unit through the shared cache,
# so a release is cache-warm for every machine that builds it next.
if [ -z "${RUSTC_WRAPPER:-}" ] && [ -f "$HOME/.config/sccache/env" ]; then
    set -a
    # shellcheck disable=SC1091
    . "$HOME/.config/sccache/env"
    set +a
fi
IROH_TUN_REPO=${IROH_TUN_REPO:-https://github.com/ajmwagar/iroh-tun.git}
# Deliberately outside `$HOME`: cargo walks up from a manifest until it finds a
# workspace root, so a stray `Cargo.toml` anywhere above the checkout makes the
# build refuse with "current package believes it's in a workspace when it's not".
# One in the home directory is enough to break every iroh-tun build on the box.
IROH_TUN_SRC=${IROH_TUN_SRC:-${TMPDIR:-/tmp}/mycelium-iroh-tun-src}

# These are the binaries the unified installer currently knows how to place.
# `myceliumd` and `mycelium-dns-resolver` are compatibility artifacts; see
# docs/native-components.md before removing them from this list.
COMPONENTS=(
    mycelium
    myceliumd
    mycelium-frontdoor
    palisade
    mycelium-ingress
    mycelium-dns-resolver
    geoded
    mycelium-vfs
)

# `iroh-tun` is built from its own repository, so it is staged separately rather
# than through COMPONENTS: that loop reads binaries out of this workspace's
# target directory, and this one is not in it. It belongs to the artifact all the
# same, because a node that has to compile its own tunnel is a node that needs a
# Rust toolchain just to enrol - which is what a release exists to stop.
RELEASE_COMPONENTS=("${COMPONENTS[@]}" iroh-tun)

# Crates that compile for `wasm32-wasip2`: policy and protocol with no OS
# dependencies, which is what a spore can link. There is deliberately no daemon
# here - it opens TUN devices and shells out to launchctl/systemctl, so it
# cannot exist in a WASI world, and an archive that implied otherwise would fail
# at the first import.
WASI_CRATES=(
    mycelium-core
    mycelium-dns-policy
    mycelium-iroh-discovery
    mycelium-peer-protocol
)

ASSETS=()
BUILT_TARGETS=()

say() { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'USAGE'
usage: scripts/release.sh --version VERSION [options]

Builds the Mycelium workspace for one or more targets and optionally creates
or updates a GitHub release. No GitHub Actions workflow is involved.

Required (unless --watch):
  --version VERSION      release version, without the leading `v`

Targets:
  --target TRIPLE        target to build; repeatable (default: host target)
                         macOS: aarch64-apple-darwin, x86_64-apple-darwin
                         Linux: x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu,
                                armv7-unknown-linux-gnueabihf,
                                x86_64-unknown-linux-musl, aarch64-unknown-linux-musl

Remote builds:
  --remote-host HOST     build Linux targets on HOST through `fpl-bob remote`
  --remote-mac-host HOST build macOS targets on HOST through `fpl-bob remote`
  --remote-clean         remove the remote workspace after copy-back
  --remote-session NAME  remote session prefix (default mycelium-release)

Publishing:
  --publish              create/upload the GitHub release with `gh`
  --draft                create the GitHub release as a draft
  --clobber              replace existing GitHub release assets
  --notes-file PATH      release notes; otherwise GitHub generates them
  --repo OWNER/REPO      GitHub repository (default: gh repo view)

Signing and mesh:
  --apple-identity NAME  codesign macOS binaries with this identity
  --mesh                 publish the signed release set to the running daemon
  --signing-key PATH     Ed25519 release key for --mesh
  --manifest-signing-key PATH
                         OpenSSH key that signs release-manifests.json, so a host
                         can verify it with stock ssh-keygen before executing
                         anything (default: $MYCELIUM_RELEASE_SSH_KEY)

QEMU release acceptance (required for --publish and --mesh):
  --qemu-image PATH          verified self-booting fungOS qcow2
  --qemu-image-sha256 SHA    pinned image digest
  --previous-release PATH    previous signed x86_64 Linux release archive
  --previous-release-sha256 SHA
                             pinned previous archive digest
  --qemu-matrix PATH         canonical rnpx matrix v2 (38 dependencies, required stages)
  Env equivalents: MYCELIUM_QEMU_IMAGE, MYCELIUM_QEMU_IMAGE_SHA256,
  MYCELIUM_QEMU_PREVIOUS, MYCELIUM_QEMU_PREVIOUS_SHA256.
  The gate boots a clean OVMF guest, installs the candidate, checks services and
  reboot, then repeats previous->candidate upgrade. macOS/Windows acceptance is
  a separate native lane. Missing image/previous/evidence fails closed.

Automation:
  --watch                poll v* tags and release new ones; implies --publish
  --once                 with --watch, check once and exit
  --interval SECONDS     watch interval (default 300)

Other:
  --from-tag TAG         derive VERSION from TAG; HEAD must be at that tag
  --out DIR              output directory (default dist/releases)
  --allow-dirty          permit a dirty worktree
  --rebuild              build every target even if an archive for this commit
                         is already staged (default: reuse it)
  --allow-version-drift  permit Cargo.toml version != --version
  --dry-run              print the plan; do not build or publish
  -h, --help             this text
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version) [ $# -ge 2 ] || die "--version needs a value"; VERSION=$2; shift 2 ;;
        --target) [ $# -ge 2 ] || die "--target needs a value"; TARGETS+=("$2"); shift 2 ;;
        --publish) PUBLISH=1; shift ;;
        --draft) DRAFT=1; shift ;;
        --clobber) CLOBBER=1; shift ;;
        --notes-file) [ $# -ge 2 ] || die "--notes-file needs a path"; NOTES=$2; shift 2 ;;
        --repo) [ $# -ge 2 ] || die "--repo needs OWNER/REPO"; GH_REPO=$2; shift 2 ;;
        --apple-identity) [ $# -ge 2 ] || die "--apple-identity needs a name"; APPLE_IDENTITY=$2; shift 2 ;;
        --mesh) MESH=1; shift ;;
        --qemu-image) QEMU_IMAGE=$2; shift 2 ;;
        --qemu-image-sha256) QEMU_IMAGE_SHA=$2; shift 2 ;;
        --previous-release) QEMU_PREVIOUS=$2; shift 2 ;;
        --previous-release-sha256) QEMU_PREVIOUS_SHA=$2; shift 2 ;;
        --qemu-matrix) QEMU_MATRIX=$2; shift 2 ;;
        --signing-key) [ $# -ge 2 ] || die "--signing-key needs a path"; SIGNING_KEY=$2; shift 2 ;;
        --manifest-signing-key) [ $# -ge 2 ] || die "--manifest-signing-key needs a path"; MANIFEST_SIGNING_KEY=$2; shift 2 ;;
        --remote-host) [ $# -ge 2 ] || die "--remote-host needs a host"; REMOTE_HOST=$2; shift 2 ;;
        --remote-mac-host) [ $# -ge 2 ] || die "--remote-mac-host needs a host"; REMOTE_MAC_HOST=$2; shift 2 ;;
        --remote-clean) REMOTE_CLEAN=1; shift ;;
        --remote-session) [ $# -ge 2 ] || die "--remote-session needs a name"; REMOTE_SESSION_PREFIX=$2; shift 2 ;;
        --watch) WATCH=1; PUBLISH=1; shift ;;
        --once) WATCH_ONCE=1; shift ;;
        --interval) [ $# -ge 2 ] || die "--interval needs seconds"; INTERVAL=$2; shift 2 ;;
        --from-tag) [ $# -ge 2 ] || die "--from-tag needs a tag"; FROM_TAG=$2; shift 2 ;;
        --out) [ $# -ge 2 ] || die "--out needs a directory"; OUT=$2; shift 2 ;;
        --allow-dirty) ALLOW_DIRTY=1; shift ;;
        --rebuild) REBUILD=1; shift ;;
        --allow-version-drift) ALLOW_VERSION_DRIFT=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

absolute_path() {
    case "$1" in
        /*) printf '%s' "$1" ;;
        *) printf '%s/%s' "$ROOT" "$1" ;;
    esac
}

if [ -n "$OUT" ]; then OUT=$(absolute_path "$OUT"); fi
if [ -n "$NOTES" ]; then NOTES=$(absolute_path "$NOTES"); fi
if [ -n "$SIGNING_KEY" ]; then SIGNING_KEY=$(absolute_path "$SIGNING_KEY"); fi

host_target() {
    rustc -vV 2>/dev/null | sed -n 's/^host: //p'
}

require_version() {
    [ -n "$VERSION" ] || die "--version is required (or use --from-tag)"
    case "$VERSION" in
        *[!0-9A-Za-z.+-]*) die "invalid version: $VERSION" ;;
    esac
    [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] \
        || die "version must be semver, got: $VERSION"
}

workspace_version() {
    sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1
}

check_clean() {
    [ "$ALLOW_DIRTY" = 1 ] && return 0
    if [ -n "$(git status --porcelain)" ]; then
        die "worktree has uncommitted changes; commit them or pass --allow-dirty"
    fi
}

check_tag() {
    if [ -n "$FROM_TAG" ]; then
        VERSION=${FROM_TAG#v}
        git rev-parse --verify "$FROM_TAG^{commit}" >/dev/null 2>&1 \
            || die "tag does not exist: $FROM_TAG"
        [ "$(git rev-parse HEAD)" = "$(git rev-parse "$FROM_TAG^{commit}")" ] \
            || die "HEAD is not at $FROM_TAG; check out the tag first"
    fi
    require_version
    local manifest
    manifest=$(workspace_version)
    if [ -n "$manifest" ] && [ "$VERSION" != "$manifest" ] && [ "$ALLOW_VERSION_DRIFT" != 1 ]; then
        die "Cargo.toml says $manifest, releasing $VERSION; bump it or pass --allow-version-drift"
    fi
}

default_targets() {
    if [ ${#TARGETS[@]} -eq 0 ]; then
        local target
        target=$(host_target)
        [ -n "$target" ] || die "cannot determine host target; pass --target"
        TARGETS=("$target")
    fi
    order_by_cost
}

# Cheapest first. A wasm build is seconds and an ARM Linux cross build is ten
# minutes, so a matrix that starts with the expensive one spends its budget
# before it knows the cheap ones work. Ordering by cost also means a run that
# dies late still leaves the earlier archives staged for reuse.
order_by_cost() {
    local ranked=()
    local target rank
    for target in "${TARGETS[@]}"; do
        rank=3
        case "$target" in
            wasm32-*) rank=0 ;;
            *-apple-darwin) rank=1 ;;
            *-unknown-linux-musl) rank=2 ;;
        esac
        ranked+=("$rank $target")
    done
    local sorted
    sorted=$(printf '%s\n' "${ranked[@]}" | sort -n -k1,1 | cut -d' ' -f2-)
    TARGETS=()
    while IFS= read -r target; do
        [ -n "$target" ] && TARGETS+=("$target")
    done <<< "$sorted"
}

# The tunnel binary, for the same target as everything else in the archive.
#
# Built locally even when the crates above are built remotely: one extra crate
# cross-compiles where a workspace's worth of them does not, and an archive
# without the binary the `--vpn` component installs is an archive a node cannot
# use without a toolchain anyway.
stage_iroh_tun() {
    local target=$1
    local stage=$2
    local src=$IROH_TUN_SRC
    if [ "$DRY_RUN" = 1 ]; then
        note "would build iroh-tun for $target from $IROH_TUN_REPO"
        note "would stage $stage/iroh-tun"
        return 0
    fi
    if [ -d "$src/.git" ]; then
        git -C "$src" remote set-url origin "$IROH_TUN_REPO"
        git -C "$src" fetch --depth 1 origin
        git -C "$src" reset --hard FETCH_HEAD
    else
        mkdir -p "$(dirname "$src")"
        git clone --depth 1 "$IROH_TUN_REPO" "$src"
    fi
    local build=(cargo build --release --locked --target "$target")
    if [[ "$target" == *-unknown-linux-musl ]] && command -v cargo-zigbuild >/dev/null 2>&1; then
        build=(cargo zigbuild --release --locked --target "$target")
    fi
    say "Building iroh-tun for $target"
    # Its own target dir, deliberately. iroh-tun is a separate workspace, and
    # the release exports `CARGO_TARGET_DIR` for the mycelium build - pointing
    # an unrelated workspace at it puts the binary somewhere this script does
    # not look, and mixes two projects' artifacts in one cache.
    ( cd "$src" && CARGO_TARGET_DIR="$src/target" "${build[@]}" )
    local binary="$src/target/$target/release/iroh-tun"
    [ -f "$binary" ] || die "iroh-tun built no binary for $target"
    install -m 755 "$binary" "$stage/iroh-tun"
}

build_target() {
    local target=$1
    case "$target" in
        *[!A-Za-z0-9_.-]*) die "invalid target triple: $target" ;;
    esac
    local target_dir="$CARGO_TARGET_DIR/$target/release"
    local stage="$OUT/v$VERSION/$target"
    local asset="$OUT/v$VERSION/mycelium-v$VERSION-$target.tar.gz"
    local stamp="$OUT/v$VERSION/.built-$target"
    local commit
    commit=$(git rev-parse HEAD)
    # Resumable: an archive from a previous run at the same commit is the same
    # archive. Decided here, before the build, because staging reads build output
    # - a check placed after it has already paid for the thing it meant to skip.
    if [ "$REBUILD" != 1 ] && [ "$DRY_RUN" != 1 ] && [ -f "$asset" ] && [ -f "$stamp" ] \
        && [ "$(cat "$stamp")" = "$commit" ] && [ -z "$(git status --porcelain)" ]; then
        say "Reusing $target from a previous run at $commit"
        ASSETS+=("$asset")
        BUILT_TARGETS+=("$target")
        return 0
    fi
    local build
    local wasi=0
    [[ "$target" == wasm32-* ]] && wasi=1
    if [ "$wasi" = 1 ]; then
        local packages=()
        local crate
        for crate in "${WASI_CRATES[@]}"; do packages+=(-p "$crate"); done
        build=(cargo build --release --locked --target "$target" "${packages[@]}")
    else
        build=(cargo build --release --locked --target "$target"
            -p mycelium-cli --features mycelium-cli/iroh-sync -p mycelium-vfs
            -p mycelium-frontdoor -p palisade -p mycelium-driver-dnsmasq -p geoded -p myceliumd)
    fi
    if [[ "$target" == *-unknown-linux-musl ]] && command -v cargo-zigbuild >/dev/null 2>&1; then
        build=(cargo zigbuild --release --locked --target "$target"
            -p mycelium-cli --features mycelium-cli/iroh-sync -p mycelium-vfs
            -p mycelium-frontdoor -p palisade -p mycelium-driver-dnsmasq -p geoded -p myceliumd)
    fi
    local remote=0 remote_host=
    if [ -n "$REMOTE_HOST" ] && [[ "$target" == *-linux-* ]]; then
        remote=1
        remote_host=$REMOTE_HOST
    elif [ -n "$REMOTE_MAC_HOST" ] && [[ "$target" == *-apple-darwin ]]; then
        remote=1
        remote_host=$REMOTE_MAC_HOST
    fi
    if [ "$remote" = 1 ]; then
        command -v "$FPL_BOB" >/dev/null 2>&1 \
            || die "remote builds need fpl-bob on PATH (or set MYCELIUM_RELEASE_FPL_BOB)"
        # The remote host must already have the target installed and, for the
        # GNU ARM target, the matching cross linker. agora-one currently has
        # aarch64-unknown-linux-gnu and aarch64-linux-gnu-gcc.
        # A musl target needs zig as the C compiler, on the remote exactly as
        # here: aws-lc-sys assembles per-architecture sources, and the host gcc
        # assembles ARM64 into x86 errors ("too many memory references for
        # adc"). `cargo zigbuild` sets CC/AR for the target itself.
        local remote_cargo=(cargo build --release --locked --target "$target")
        local remote_cc=host
        if [[ "$target" == *-unknown-linux-musl ]]; then
            remote_cargo=(cargo zigbuild --release --locked --target "$target")
            remote_cc=zig
        fi
        local remote_build=("${remote_cargo[@]}"
            -p mycelium-cli --features mycelium-cli/iroh-sync -p mycelium-vfs
            -p mycelium-frontdoor -p palisade -p mycelium-driver-dnsmasq -p geoded -p myceliumd)
        if [ "$target" = aarch64-unknown-linux-gnu ]; then
            remote_build=(env CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
                "${remote_build[@]}")
        elif [ "$target" = armv7-unknown-linux-gnueabihf ]; then
            remote_build=(env CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc \
                "${remote_build[@]}")
        fi
        # The remote session directory is this build's cache key, so it names the C
        # toolchain as well as the target. A musl build that once ran with the host
        # cc leaves host objects in its target dir, and cargo will not rerun that
        # build script later just because `CC_<target>` appeared: cc-rs only asks
        # cargo to watch the env vars it consulted, and that run consulted none.
        local session="${REMOTE_SESSION_PREFIX}-${VERSION}-${target}-${remote_cc}"
        session=$(printf '%s' "$session" | tr -c 'A-Za-z0-9_.-' '-')
        # The absolute back path is the one bob maps into its session and
        # fetches reliably. A relative path never completed in testing, and a
        # smaller payload (copy the components into a subdirectory first) needs
        # that fixed in bob before it can replace this.
        local bob_args=(remote --host "$remote_host" --session "$session" \
            --back "$target_dir")
        [ "$REMOTE_CLEAN" = 1 ] && bob_args+=(--clean)
        say "Building $target on $remote_host through fpl-bob remote"
        if [ "$DRY_RUN" = 1 ]; then
            note "+ $FPL_BOB ${bob_args[*]} -- ${remote_build[*]}"
            note "would stage $stage"
            return 0
        fi
        "$FPL_BOB" "${bob_args[@]}" -- "${remote_build[@]}"
    else
        say "Building $target"
        if [ "$DRY_RUN" = 1 ]; then
            note "+ ${build[*]}"
            note "would stage $stage"
            return 0
        fi
        "${build[@]}"
    fi

    rm -rf "$stage"
    mkdir -p "$stage"
    local binary
    local staged=()
    if [ "$wasi" = 1 ]; then
        for binary in "${WASI_CRATES[@]}"; do
            local artifact="$target_dir/lib${binary//-/_}.rlib"
            [ -f "$artifact" ] || die "missing wasm output: $artifact"
            install -m 644 "$artifact" "$stage/lib${binary//-/_}.rlib"
            staged+=("lib${binary//-/_}.rlib")
        done
    else
        for binary in "${COMPONENTS[@]}"; do
            [ -f "$target_dir/$binary" ] || die "missing build output: $target_dir/$binary"
            install -m 755 "$target_dir/$binary" "$stage/$binary"
            staged+=("$binary")
        done
        stage_iroh_tun "$target" "$stage"
        staged+=(iroh-tun)
    fi

    if [[ "$target" == *-apple-darwin ]] && [ -n "$APPLE_IDENTITY" ]; then
        for binary in "${RELEASE_COMPONENTS[@]}"; do
            codesign --force --options runtime --timestamp \
                --sign "$APPLE_IDENTITY" "$stage/$binary"
            codesign --verify --strict "$stage/$binary"
        done
    elif [[ "$target" == *-apple-darwin ]]; then
        warn "macOS binaries are unsigned; pass --apple-identity to codesign"
    fi

    {
        printf 'version=%s\n' "$VERSION"
        printf 'channel=%s\n' "$CHANNEL"
        printf 'target=%s\n' "$target"
        printf 'commit=%s\n' "$(git rev-parse HEAD)"
        printf 'built_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf 'rustc=%s\n' "$(rustc --version 2>/dev/null || echo unknown)"
        printf 'components=%s\n' "${staged[*]}"
    } >"$stage/BUILD-INFO"
    cp -f LICENSE LICENSE-APACHE "$stage/"

    : >"$stage/SHA256SUMS"
    for binary in "${staged[@]}" BUILD-INFO LICENSE LICENSE-APACHE; do
        printf '%s  %s\n' "$(sha256_file "$stage/$binary")" "$binary" >>"$stage/SHA256SUMS"
    done

    mkdir -p "$OUT/v$VERSION"
    tar -C "$stage" -czf "$asset" .
    printf '%s' "$commit" >"$stamp"
    ASSETS+=("$asset")
    BUILT_TARGETS+=("$target")
    note "wrote $asset"
}

write_release_metadata() {
    local dir="$OUT/v$VERSION"
    local set="$dir/release-set.json"
    local metadata="$dir/release-metadata.json"
    local target
    if [ "$DRY_RUN" = 1 ]; then
        note "would write $set"
        note "would write $metadata"
        return 0
    fi
    mkdir -p "$dir"
    # The metadata describes the artifacts, so the commit is read from the
    # artifacts. Reading HEAD here instead made v0.1.1 publish as "commit
    # 7406ffc" while every archive inside it was built at a101eda - the dist
    # directory had outlived the checkout that produced it, and nothing noticed.
    local artifact_commit="" target_commit
    for target in "${BUILT_TARGETS[@]}"; do
        local stamp="$dir/.built-$target"
        [ -f "$stamp" ] || die "no build stamp for $target; cannot describe what was archived"
        target_commit=$(cat "$stamp")
        [ -n "$target_commit" ] || die "empty build stamp for $target"
        if [ -z "$artifact_commit" ]; then
            artifact_commit=$target_commit
        elif [ "$target_commit" != "$artifact_commit" ]; then
            # Archives from two commits cannot be described by one release.
            die "release set mixes commits: $target at ${target_commit:0:12}, earlier targets at ${artifact_commit:0:12}; pass --rebuild"
        fi
    done
    {
        printf '{\n  "version": "%s",\n  "channel": "%s",\n  "artifacts": [' "$VERSION" "$CHANNEL"
        local first=1
        for target in "${BUILT_TARGETS[@]}"; do
            [ "$first" = 1 ] || printf ','
            first=0
            printf '\n    {"target": "%s", "binary": "%s/mycelium"}' \
                "$target" "$target"
        done
        printf '\n  ]\n}\n'
    } >"$set"
    {
        printf '{\n  "version": "%s",\n  "channel": "%s",\n  "commit": "%s",\n  "generated_at": "%s",\n  "targets": [\n' \
            "$VERSION" "$CHANNEL" "$artifact_commit" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        local first=1
        for target in "${BUILT_TARGETS[@]}"; do
            [ "$first" = 1 ] || printf ',\n'
            first=0
            printf '    {"target": "%s", "archive": "mycelium-v%s-%s.tar.gz", "sha256": "%s"}' \
                "$target" "$VERSION" "$target" "$(sha256_file "$dir/mycelium-v$VERSION-$target.tar.gz")"
        done
        printf '\n  ]\n}\n'
    } >"$metadata"
    ASSETS+=("$set" "$metadata")
    : >"$dir/SHA256SUMS"
    local asset
    for asset in "${ASSETS[@]}"; do
        [ -f "$asset" ] || continue
        printf '%s  %s\n' "$(sha256_file "$asset")" "$(basename "$asset")" >>"$dir/SHA256SUMS"
    done
    ASSETS+=("$dir/SHA256SUMS")
}

# A release a host can verify: one signed manifest per target, over the binary
# that will run. The archive checksum beside it is not the trust anchor - it
# travels on the same channel as the archive - so a published release without a
# signing key is refused rather than published unverifiable.
write_release_manifests() {
    local dir="$OUT/v$VERSION"
    local manifests="$dir/release-manifests.json"
    local target
    if [ "$DRY_RUN" = 1 ]; then
        note "would write $manifests"
        return 0
    fi
    if [ -z "$SIGNING_KEY" ]; then
        if [ "$PUBLISH" = 1 ]; then
            die "--publish needs --signing-key: a release without signed manifests cannot be verified by a host"
        fi
        note "no --signing-key; skipping release manifests"
        return 0
    fi
    local binary="$ROOT/target/release/mycelium"
    [ -x "$binary" ] || binary=$(command -v mycelium || true)
    [ -n "$binary" ] && [ -x "$binary" ] || die "the mycelium CLI is needed to sign release manifests"
    {
        printf '[\n'
        local first=1
        for target in "${BUILT_TARGETS[@]}"; do
            local staged="$dir/$target/mycelium"
            [ -f "$staged" ] || die "missing $staged; cannot sign a manifest for $target"
            [ "$first" = 1 ] || printf ',\n'
            first=0
            "$binary" releases manifest --binary "$staged" --version "$VERSION" \
                --channel "$CHANNEL" --target "$target" --signing-key "$SIGNING_KEY"
        done
        printf '\n]\n'
    } >"$manifests"
    ASSETS+=("$manifests")
    note "wrote $manifests"

    # A signature a stock host can check before it runs anything: ssh-keygen
    # ships with macOS and verifies Ed25519, while the system LibreSSL cannot.
    # Publishing is refused without one, so a release is never unverifiable.
    [ -n "$MANIFEST_SIGNING_KEY" ] || die "--publish needs --manifest-signing-key (or MYCELIUM_RELEASE_SSH_KEY): a manifest without an OS-verifiable signature cannot bootstrap a host"
    [ -f "$MANIFEST_SIGNING_KEY" ] || die "manifest signing key not found: $MANIFEST_SIGNING_KEY"
    ssh-keygen -Y sign -f "$MANIFEST_SIGNING_KEY" -n mycelium-release "$manifests" >/dev/null
    local sig="$manifests.sig"
    local allowed="$dir/allowed_signers"
    printf 'release@fpl.dev %s\n' "$(cat "$MANIFEST_SIGNING_KEY.pub")" >"$allowed"
    ASSETS+=("$sig" "$allowed")
    note "signed $manifests (ssh-keygen -Y, namespace mycelium-release)"
}

qemu_acceptance() {
    [ "$PUBLISH" = 1 ] || [ "$MESH" = 1 ] || return 0
    local stage="$OUT/v$VERSION/qemu-acceptance"
    if [ "$DRY_RUN" = 1 ]; then
        note "would run full-slice QEMU acceptance before publishing (candidate + previous->candidate upgrade)"
        return 0
    fi
    [ -n "$QEMU_IMAGE" ] || die "MYCELIUM_QEMU_IMAGE is required before --publish/--mesh (fail closed)"
    [ -f "$QEMU_IMAGE" ] || die "QEMU image not found: $QEMU_IMAGE"
    [ -n "$QEMU_IMAGE_SHA" ] || QEMU_IMAGE_SHA=$(sha256_file "$QEMU_IMAGE")
    [ -n "$QEMU_PREVIOUS" ] || die "MYCELIUM_QEMU_PREVIOUS (previous release archive) is required for the upgrade matrix"
    [ -n "$QEMU_MATRIX" ] || die "MYCELIUM_QEMU_MATRIX (canonical rnpx matrix v2) is required; promotion cannot be inferred"
    [ -f "$QEMU_MATRIX" ] || die "canonical matrix not found: $QEMU_MATRIX"
    [ -f "$QEMU_PREVIOUS" ] || die "previous release archive not found: $QEMU_PREVIOUS"
    [ -n "$QEMU_PREVIOUS_SHA" ] || QEMU_PREVIOUS_SHA=$(sha256_file "$QEMU_PREVIOUS")
    local candidate
    candidate=$(find "$OUT/v$VERSION" -maxdepth 1 -type f -name "mycelium-v$VERSION-x86_64-unknown-linux-*.tar.gz" | sort | head -1)
    [ -n "$candidate" ] || die "no x86_64 Linux release archive staged for QEMU acceptance"
    local candidate_sha; candidate_sha=$(sha256_file "$candidate")
    local vfs_args=(--require-vfs)
    [ "$QEMU_REQUIRE_VFS" = 0 ] && vfs_args=(--no-require-vfs)
    local out="$stage"; [ -n "$QEMU_ACCEPTANCE_OUT" ] && out="$QEMU_ACCEPTANCE_OUT"
    say "Running full-slice QEMU acceptance before promotion"
    if ! "$ROOT/scripts/release-qemu-acceptance.sh"         --candidate "$candidate" --candidate-sha256 "$candidate_sha"         --previous "$QEMU_PREVIOUS" --previous-sha256 "$QEMU_PREVIOUS_SHA"         --image "$QEMU_IMAGE" --image-sha256 "$QEMU_IMAGE_SHA"         --promotion --matrix "$QEMU_MATRIX" "${vfs_args[@]}" --out "$out" \
        --receipt-prefix "mycelium/releases/v$VERSION/qemu-acceptance"; then
        die "QEMU acceptance failed for $VERSION; refusing to publish or promote"
    fi
    [ -f "$out/summary.json" ] || die "QEMU acceptance produced no summary; refusing to publish"
    cp "$out/summary.json" "$OUT/v$VERSION/mycelium-v$VERSION-qemu-acceptance.json"
    ASSETS+=("$OUT/v$VERSION/mycelium-v$VERSION-qemu-acceptance.json")
    note "acceptance evidence: $out/summary.json"
}

publish_release() {
    [ "$PUBLISH" = 1 ] || return 0
    local tag="v$VERSION"
    if [ "$DRY_RUN" = 1 ]; then
        note "would publish $tag to ${GH_REPO:-the current GitHub repository} with the archives and metadata"
        return 0
    fi
    command -v gh >/dev/null 2>&1 || die "gh is required for --publish"
    gh auth status >/dev/null 2>&1 || die "gh is not authenticated; run gh auth login"
    if [ -z "$GH_REPO" ]; then
        GH_REPO=$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null || true)
    fi
    [ -n "$GH_REPO" ] || die "cannot determine GitHub repository; pass --repo"
    local args=()
    if [ -n "$NOTES" ]; then
        args+=(--notes-file "$NOTES")
    else
        args+=(--generate-notes)
    fi
    if gh release view "$tag" --repo "$GH_REPO" >/dev/null 2>&1; then
        if [ "$CLOBBER" = 1 ]; then
            gh release upload "$tag" "${ASSETS[@]}" --repo "$GH_REPO" --clobber
        else
            gh release upload "$tag" "${ASSETS[@]}" --repo "$GH_REPO"
        fi
    else
        [ "$DRAFT" = 1 ] && args+=(--draft)
        [ "$CHANNEL" != stable ] && args+=(--prerelease)
        gh release create "$tag" --repo "$GH_REPO" \
            --title "Mycelium $tag" --target "$(git rev-parse HEAD)" \
            "${args[@]}" "${ASSETS[@]}"
    fi
}

publish_mesh() {
    [ "$MESH" = 1 ] || return 0
    [ -n "$SIGNING_KEY" ] || die "--mesh needs --signing-key"
    local set="$OUT/v$VERSION/release-set.json"
    if [ "$DRY_RUN" = 1 ]; then
        note "would publish $set to the mesh with $SIGNING_KEY"
        return 0
    fi
    [ -f "$set" ] || die "missing $set"
    local binary="$ROOT/target/release/mycelium"
    [ -x "$binary" ] || binary=$(command -v mycelium || true)
    [ -n "$binary" ] && [ -x "$binary" ] || die "mycelium CLI is needed for --mesh"
    "$binary" releases publish-set --manifest "$set" --signing-key "$SIGNING_KEY" --write
}

run_once() {
    check_tag
    check_clean
    default_targets
    local started total
    started=$(date +%s)
    total=${#TARGETS[@]}
    local i=0 target t0
    for target in "${TARGETS[@]}"; do
        i=$((i + 1))
        t0=$(date +%s)
        say "[$i/$total] $target"
        build_target "$target"
        note "$target took $(( $(date +%s) - t0 ))s"
    done
    write_release_manifests
    write_release_metadata
    qemu_acceptance
    publish_release
    publish_mesh
    say "Release $VERSION staged in $OUT/v$VERSION"
    note "total $(( $(date +%s) - started ))s"
}

watch_tags() {
    [ "$PUBLISH" = 1 ] || die "--watch requires --publish"
    local state="$OUT/state"
    local released="$state/released-tags"
    mkdir -p "$state"
    touch "$released"
    while true; do
        git fetch --tags --quiet origin || warn "could not fetch tags; using local tags"
        local tag
        while IFS= read -r tag; do
            [ -n "$tag" ] || continue
            grep -qxF "$tag" "$released" 2>/dev/null && continue
            local version=${tag#v}
            local worktree="$state/worktrees/$tag"
            rm -rf "$worktree"
            if ! git worktree add --detach "$worktree" "$tag" >/dev/null 2>&1; then
                warn "could not create worktree for $tag; will retry"
                continue
            fi
            local args=(--version "$version" --channel "$CHANNEL" --publish --out "$OUT")
            local target
            for target in "${TARGETS[@]}"; do args+=(--target "$target"); done
            [ "$CLOBBER" = 1 ] && args+=(--clobber)
            [ "$DRAFT" = 1 ] && args+=(--draft)
            [ -n "$GH_REPO" ] && args+=(--repo "$GH_REPO")
            [ -n "$APPLE_IDENTITY" ] && args+=(--apple-identity "$APPLE_IDENTITY")
            [ -n "$REMOTE_HOST" ] && args+=(--remote-host "$REMOTE_HOST" --remote-session "$REMOTE_SESSION_PREFIX")
            [ -n "$REMOTE_MAC_HOST" ] && args+=(--remote-mac-host "$REMOTE_MAC_HOST")
            [ "$REMOTE_CLEAN" = 1 ] && args+=(--remote-clean)
            [ "$MESH" = 1 ] && args+=(--mesh)
            [ -n "$SIGNING_KEY" ] && args+=(--signing-key "$SIGNING_KEY")
            if ( cd "$worktree" && "$worktree/scripts/release.sh" "${args[@]}" ); then
                printf '%s\n' "$tag" >>"$released"
                say "released $tag"
            else
                warn "release $tag failed; will retry"
            fi
            git worktree remove --force "$worktree" >/dev/null 2>&1 || true
        done < <(git tag -l 'v*' --sort=v:refname)
        [ "$WATCH_ONCE" = 1 ] && return 0
        sleep "$INTERVAL"
    done
}

if [ "$WATCH" = 1 ]; then
    default_targets
    if [ "$DRY_RUN" = 1 ]; then
        note "would poll v* tags for ${TARGETS[*]} and publish"
        exit 0
    fi
    watch_tags
else
    run_once
fi
