#!/bin/sh
# Keep lease discovery fresh, then run Prometheus in the foreground so the
# service manager owns exactly one process and one restart policy.
set -eu
state=${MYCELIUM_MANAGED_STATE:-$HOME/.mycelium/managed/prometheus-ha}
prometheus=${PROMETHEUS_BIN:-$(cat "$state/prometheus.bin" 2>/dev/null || echo "$state/bin/prometheus")}
listen=${PROMETHEUS_LISTEN:-$(cat "$state/listen" 2>/dev/null || echo 127.0.0.1:9090)}
retention=${PROMETHEUS_RETENTION:-15d}
mkdir -p "$state/data" "$state/targets"

"$state/discover.sh" || true
(
    while :; do
        sleep 30
        "$state/discover.sh" || true
    done
) &
discovery=$!
cleanup() {
    kill "$discovery" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

"$prometheus" \
    --config.file="$state/prometheus.yml" \
    --storage.tsdb.path="$state/data" \
    --storage.tsdb.retention.time="$retention" \
    --web.listen-address="$listen" &
server=$!
trap 'kill "$server" "$discovery" 2>/dev/null || true' EXIT INT TERM
wait "$server"
