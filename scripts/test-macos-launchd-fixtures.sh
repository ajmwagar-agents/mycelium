#!/usr/bin/env bash
# Fixture tests for the macOS tray/Loam installer lane.
#
# Runs on Linux by putting a fake `uname`/`launchctl`/`xattr` first on PATH.
# It never touches the real launchd domain and never starts a GUI.
set -Eeuo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/mycelium-macos-fixtures.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
ok() { printf 'ok - %s\n' "$1"; }

mkdir -p "$WORK/bin" "$WORK/home/Applications" "$WORK/bin-src"
cat >"$WORK/bin/uname" <<'SH'
#!/bin/sh
case "$1" in
    -s) printf 'Darwin\n' ;;
    -m) printf 'arm64\n' ;;
    *) /usr/bin/uname "$@" ;;
esac
SH
cat >"$WORK/bin/launchctl" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >>"$MYCELIUM_TEST_LAUNCHCTL_LOG"
exit 0
SH
cat >"$WORK/bin/xattr" <<'SH'
#!/bin/sh
exit 0
SH
chmod 755 "$WORK/bin/uname" "$WORK/bin/launchctl" "$WORK/bin/xattr"
export PATH="$WORK/bin:$PATH" MYCELIUM_TEST_LAUNCHCTL_LOG="$WORK/launchctl.log"

make_app() {
    local path=$1 label=$2
    mkdir -p "$path/Contents/MacOS"
    printf '#!/bin/sh\nexit 0\n' >"$path/Contents/MacOS/Mycelium"
    chmod 755 "$path/Contents/MacOS/Mycelium"
    cat >"$path/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>$label</string></dict></plist>
PLIST
}
make_app "$WORK/Mycelium.app" dev.fpl.mycelium
make_app "$WORK/Mycelium Canary.app" dev.fpl.mycelium.canary

MYCELIUM_INSTALL_LIB=1
export MYCELIUM_INSTALL_LIB
# shellcheck disable=SC1091
source "$ROOT/install.sh"
REPO_ROOT=$ROOT

HOME="$WORK/home"
LOCAL_BIN="$HOME/.local/bin"
MYCELIUM_HOME="$HOME/.mycelium"
ROOT="$WORK/repo"
START=1
DRY_RUN=0
CHANNEL=stable
MENUBAR_APP="$WORK/Mycelium.app"
install_macos_tray >/dev/null
stable_plist="$HOME/Library/LaunchAgents/dev.fpl.mycelium-menubar.plist"
[ -x "$HOME/Applications/Mycelium.app/Contents/MacOS/Mycelium" ] || fail "stable tray app not installed"
[ -f "$stable_plist" ] || fail "stable tray LaunchAgent not written"
grep -q '<string>dev.fpl.mycelium-menubar</string>' "$stable_plist" || fail "stable tray label missing"
grep -q '<key>KeepAlive</key><false/>' "$stable_plist" || fail "tray must not be kept alive"
grep -q '<key>LimitLoadToSessionType</key><string>Aqua</string>' "$stable_plist" || fail "tray must be session-scoped"
grep -q '<key>MYCELIUM_CHANNEL</key><string>stable</string>' "$stable_plist" || fail "stable channel env missing"
grep -q '<string>'"$MYCELIUM_HOME"'</string>' "$stable_plist" || fail "stable home env missing"
! grep -q 'LaunchDaemons' "$stable_plist" || fail "GUI plist references a root daemon path"
! grep -q '^bootstrap system' "$MYCELIUM_TEST_LAUNCHCTL_LOG" || fail "GUI agent bootstrapped in system domain"
stable_sum=$(sha256sum "$stable_plist" | awk '{print $1}')
ok "stable tray is a user LaunchAgent with Aqua session scope"

CHANNEL=canary
MYCELIUM_HOME="$HOME/.mycelium-canary"
MENUBAR_APP="$WORK/Mycelium Canary.app"
install_macos_tray >/dev/null
canary_plist="$HOME/Library/LaunchAgents/dev.fpl.mycelium-canary-menubar.plist"
[ -x "$HOME/Applications/Mycelium Canary.app/Contents/MacOS/Mycelium" ] || fail "canary tray app not installed"
[ -f "$canary_plist" ] || fail "canary tray LaunchAgent not written"
grep -q '<string>dev.fpl.mycelium-canary-menubar</string>' "$canary_plist" || fail "canary tray label missing"
grep -q '<key>MYCELIUM_CHANNEL</key><string>canary</string>' "$canary_plist" || fail "canary channel env missing"
grep -q '<string>'"$MYCELIUM_HOME"'</string>' "$canary_plist" || fail "canary home env missing"
[ "$(sha256sum "$stable_plist" | awk '{print $1}')" = "$stable_sum" ] || fail "canary install altered the stable tray"
ok "canary tray is isolated by label, app path, home and channel"

uninstall_out=$(HOME="$HOME" "$REPO_ROOT/uninstall.sh" --channel canary --dry-run --yes --purge 2>&1)
printf '%s\n' "$uninstall_out" | grep -q 'dev.fpl.mycelium-canary-menubar' \
    || fail "canary uninstall plan does not remove the canary tray label"
printf '%s\n' "$uninstall_out" | grep -q 'Mycelium Canary.app' \
    || fail "canary uninstall plan does not remove the canary tray app"
ok "canary uninstall recognises the isolated tray label and app"

printf '#!/bin/sh\nexit 0\n' >"$WORK/bin-src/loam"
chmod 755 "$WORK/bin-src/loam"
BIN_SRC="$WORK/bin-src"
LOAM_BIN=
install_loam >/dev/null
[ -x "$LOCAL_BIN/loam" ] || fail "Loam binary was not installed from the staged bin dir"
ok "Loam installs from a staged binary without a compiler"

printf 'all macOS launchd fixture tests passed\n'
