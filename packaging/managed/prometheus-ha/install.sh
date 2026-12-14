#!/bin/sh
# Install upstream Prometheus as a user service. The TSDB stays on this host;
# the query API binds loopback; discovery reads existing service leases.
set -eu
id=${MYCELIUM_MANAGED_ID:-prometheus-ha}
state=${MYCELIUM_MANAGED_STATE:-$HOME/.mycelium/managed/$id}
version=${PROMETHEUS_VERSION:-3.17.0}
listen=${PROMETHEUS_LISTEN:-127.0.0.1:9090}
retention=${PROMETHEUS_RETENTION:-15d}
mkdir -p "$state/bin" "$state/data" "$state/targets" "$state/logs"

case "$listen" in
    127.0.0.1:*|\[::1\]:*|localhost:*) ;;
    *) echo "install: PROMETHEUS_LISTEN=$listen is not loopback; refusing to expose the query API" >&2; exit 1 ;;
esac

sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case "$os-$arch" in
    linux-x86_64) asset=linux-amd64; sha=9a73a05033c76ccec9dba2285eabdd897d347186908fa79417356f915fdb9427 ;;
    linux-aarch64) asset=linux-arm64; sha=149efa3659ecb9b656f49ed1c3f6527e5d069730a0f7f54e072afa8f2377ae04 ;;
    darwin-x86_64) asset=darwin-amd64; sha=4828ff9547ed628178fb21aa53f7325669cb131eeca77fda502e38b806578948 ;;
    darwin-arm64) asset=darwin-arm64; sha=9b104a44c145964e774e03a846a81a7021afc2647410a8d486119ca72e8523df ;;
    *) echo "install: no pinned Prometheus $version for $os-$arch" >&2; exit 1 ;;
esac

if command -v prometheus >/dev/null 2>&1; then
    PROMETHEUS_BIN=$(command -v prometheus)
else
    archive=$state/prometheus-$version.$asset.tar.gz
    if [ ! -f "$archive" ]; then
        url="https://github.com/prometheus/prometheus/releases/download/v$version/prometheus-$version.$asset.tar.gz"
        echo "install: fetching $url"
        curl -fL --retry 3 --max-time 300 -o "$archive.part" "$url"
        mv "$archive.part" "$archive"
    fi
    echo "$sha  $archive" | sum -c -
    tar -xzf "$archive" -C "$state/bin" --strip-components=1 \
        "prometheus-$version.$asset/prometheus" "prometheus-$version.$asset/promtool"
    PROMETHEUS_BIN=$state/bin/prometheus
fi
chmod 0755 "$PROMETHEUS_BIN" "$state/bin/promtool" 2>/dev/null || true
printf '%s\n' "$PROMETHEUS_BIN" >"$state/prometheus.bin"
printf '%s\n' "$listen" >"$state/listen"

cp "$MYCELIUM_MANAGED_DIR/discover.sh" "$state/discover.sh"
cp "$MYCELIUM_MANAGED_DIR/run.sh" "$state/run.sh"
chmod 0755 "$state/discover.sh" "$state/run.sh"

cat >"$state/prometheus.yml" <<YAML
global:
  scrape_interval: 15s
  evaluation_interval: 15s
  external_labels:
    node: "$(hostname 2>/dev/null || echo unknown)"
    managed_by: "mycelium-prometheus-ha"

scrape_configs:
  - job_name: soil-metrics
    metrics_path: /metrics
    file_sd_configs:
      - files:
          - $state/targets/soil.json
        refresh_interval: 30s
YAML
"$state/discover.sh" || true

if [ "$(uname -s)" = Darwin ]; then
    plist=$HOME/Library/LaunchAgents/dev.fpl.prometheus.plist
    mkdir -p "$(dirname "$plist")"
    cat >"$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>dev.fpl.prometheus</string>
<key>ProgramArguments</key><array><string>$state/run.sh</string></array>
<key>EnvironmentVariables</key><dict>
<key>MYCELIUM_MANAGED_STATE</key><string>$state</string>
<key>PROMETHEUS_LISTEN</key><string>$listen</string>
<key>PROMETHEUS_RETENTION</key><string>$retention</string>
<key>PATH</key><string>$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:$state/bin</string>
${MYCELIUM_LEASE_PATH:+<key>MYCELIUM_LEASE_PATH</key><string>$MYCELIUM_LEASE_PATH</string>}
</dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>$state/logs/prometheus.log</string>
<key>StandardErrorPath</key><string>$state/logs/prometheus.log</string>
</dict></plist>
PLIST
    launchctl bootout "gui/$(id -u)/dev.fpl.prometheus" >/dev/null 2>&1 || true
    launchctl bootstrap "gui/$(id -u)" "$plist"
else
    unit=$HOME/.config/systemd/user/mycelium-prometheus.service
    mkdir -p "$(dirname "$unit")"
    cat >"$unit" <<UNIT
[Unit]
Description=Prometheus for Soil metrics (loopback only)
After=network-online.target

[Service]
Type=simple
Environment=MYCELIUM_MANAGED_STATE=$state
Environment=PROMETHEUS_LISTEN=$listen
Environment=PROMETHEUS_RETENTION=$retention
Environment=PATH=$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:$state/bin
${MYCELIUM_LEASE_PATH:+Environment=MYCELIUM_LEASE_PATH=$MYCELIUM_LEASE_PATH}
ExecStart=$state/run.sh
Restart=always
RestartSec=10
WorkingDirectory=$state

[Install]
WantedBy=default.target
UNIT
    systemctl --user daemon-reload
    systemctl --user enable --now mycelium-prometheus.service
fi

echo "install: Prometheus $version is running on http://$listen"
echo "install: TSDB $state/data; discovery $state/targets/soil.json"
