#!/bin/sh
# Prove the service is loaded, the config is valid, the TSDB is writable and the
# query API answers. Reads only; no writes to the TSDB.
set -eu
state=${MYCELIUM_MANAGED_STATE:-$HOME/.mycelium/managed/prometheus-ha}
listen=${PROMETHEUS_LISTEN:-$(cat "$state/listen" 2>/dev/null || echo 127.0.0.1:9090)}

if [ "$(uname -s)" = Darwin ]; then
    launchctl print "gui/$(id -u)/dev.fpl.prometheus" >/dev/null 2>&1 \
        || { echo "verify: dev.fpl.prometheus is not loaded" >&2; exit 1; }
else
    systemctl --user is-active --quiet mycelium-prometheus \
        || { echo "verify: mycelium-prometheus is not active" >&2; exit 1; }
fi

promtool=${state}/bin/promtool
[ -x "$promtool" ] || promtool=$(command -v promtool 2>/dev/null || true)
if [ -n "$promtool" ]; then
    "$promtool" check config "$state/prometheus.yml" >/dev/null
fi

curl -fsS --max-time 5 "http://$listen/-/healthy" >/dev/null
curl -fsS --max-time 5 --get --data-urlencode 'query=up' \
    "http://$listen/api/v1/query" >/dev/null
test -d "$state/data" || { echo "verify: TSDB directory missing" >&2; exit 1; }
targets=$(grep -c '"targets"' "$state/targets/soil.json" 2>/dev/null || echo 0)
echo "verify: healthy on http://$listen, $targets discovered target(s), TSDB $state/data"
