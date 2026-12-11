#!/bin/sh
# Remove the service, generated config and discovered targets. The TSDB is
# deliberately preserved: deleting a time series is not an uninstall side effect.
set -eu
id=${MYCELIUM_MANAGED_ID:-prometheus-ha}
state=${MYCELIUM_MANAGED_STATE:-$HOME/.mycelium/managed/$id}
if [ "$(uname -s)" = Darwin ]; then
    launchctl bootout "gui/$(id -u)/dev.fpl.prometheus" >/dev/null 2>&1 || true
    rm -f "$HOME/Library/LaunchAgents/dev.fpl.prometheus.plist"
else
    systemctl --user disable --now mycelium-prometheus >/dev/null 2>&1 || true
    rm -f "$HOME/.config/systemd/user/mycelium-prometheus.service"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
fi
rm -f "$state/prometheus.yml" "$state/discover.sh" "$state/run.sh" "$state/prometheus.bin"
rm -rf "$state/targets" "$state/bin"
echo "uninstall: service and generated config removed; TSDB kept at $state/data"
