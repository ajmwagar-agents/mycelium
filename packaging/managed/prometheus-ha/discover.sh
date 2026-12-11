#!/bin/sh
# Rewrite the file_sd targets from the leases that hold `soil:metrics`.
#
# A lease is the existing authorization/discovery surface: it names an endpoint
# and says what the service answers. This script is a projection, not a second
# registry, and it never invents a target that no fresh lease advertises.
set -eu
state=${MYCELIUM_MANAGED_STATE:-$HOME/.mycelium/managed/prometheus-ha}
out="$state/targets/soil.json"
tmp="${out}.$$"
mkdir -p "$state/targets"
trap 'rm -f "$tmp"' EXIT

{
    echo '['
    first=1
    if [ -n "${MYCELIUM_LEASE_PATH:-}" ]; then
        leases="--path $MYCELIUM_LEASE_PATH"
    else
        leases=
    fi
    # shellcheck disable=SC2086
    mycelium-lease list $leases --tag soil:metrics 2>/dev/null | while read -r name endpoints rest; do
        [ -n "$name" ] || continue
        [ -n "$endpoints" ] || continue
        endpoint=${endpoints%%,*}
        case "$endpoint" in
            http://*|https://*) ;;
            *) continue ;;
        esac
        scheme=${endpoint%%://*}
        hostport=${endpoint#*://}
        hostport=${hostport%%/*}
        case "$name$hostport" in
            *'"'*|*'\\'*) continue ;;
        esac
        if [ "$first" -eq 1 ]; then first=0; else echo ','; fi
        printf '{"targets":["%s"],"labels":{"__scheme__":"%s","__metrics_path__":"/metrics","lease":"%s"}}' \
            "$hostport" "$scheme" "$name"
    done
    echo
    echo ']'
} >"$tmp"
mv "$tmp" "$out"
printf 'discover: %s target(s) in %s\n' \
    "$(grep -c '"targets"' "$out" 2>/dev/null || echo 0)" "$out"
