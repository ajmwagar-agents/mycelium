#!/bin/bash
# MCP health probe + bounded local recovery. No inference and no model call.
# The probe is authenticated and calls real tools; this wrapper only restarts
# local services after the failure has been observed and classified.
set -uo pipefail
ROOT=${MCP_HEALTH_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
STATE=${MCP_HEALTH_STATE:-$HOME/.local/state/mycelium/mcp-health}
PROBE="$ROOT/scripts/mcp-health-probe.mjs"
mkdir -p "$STATE"
chmod 700 "$STATE"
OUT="$STATE/last-probe.json"
ERR="$STATE/last-probe.err"
ALERTS="$STATE/alerts.jsonl"
COUNTER="$STATE/failures"
NEXT="$STATE/next-recovery-epoch"

now=$(date +%s)
failures=$(cat "$COUNTER" 2>/dev/null || echo 0)
next=$(cat "$NEXT" 2>/dev/null || echo 0)

log() {
  if command -v systemd-cat >/dev/null 2>&1; then
    systemd-cat -t mycelium-mcp-watchdog echo "$*"
  else
    logger -t mycelium-mcp-watchdog "$*" 2>/dev/null || true
  fi
}

node "$PROBE" "$@" >"$OUT" 2>"$ERR"
rc=$?

if [ $rc -eq 0 ]; then
  echo 0 >"$COUNTER"
  rm -f "$NEXT"
  log "probe ok endpoint=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("endpoint",""))' "$OUT" 2>/dev/null)"
  exit 0
fi

failures=$((failures + 1))
echo "$failures" >"$COUNTER"
delay=$((60 * (1 << (failures > 4 ? 4 : failures - 1))))
[ "$delay" -gt 900 ] && delay=900
echo $((now + delay)) >"$NEXT"

readarray -t parsed < <(python3 - "$OUT" <<'PY'
import json,sys
try: j=json.load(open(sys.argv[1]))
except Exception as e:
 print('parse-error'); print(str(e)[:200]); sys.exit(0)
fails=[s for s in j.get('steps',[]) if not s.get('ok')]
print('failures='+str(len(fails)))
for s in fails[:4]:
 e=s.get('error') or {}
 print(f"{s.get('name')}: {e.get('class','error')}: {e.get('message','')[:240]}")
print('auth='+('yes' if fails and all(('401' in str((s.get('error') or {}).get('message',''))) or ('403' in str((s.get('error') or {}).get('message',''))) or ('invalid_token' in str((s.get('error') or {}).get('message',''))) for s in fails) else 'no'))
PY
)
reason=$(printf '%s | ' "${parsed[@]}")
reason=${reason% | }
auth=${parsed[${#parsed[@]}-1]#auth=}

# Sanitized, actionable alert. Never trusts or copies the bearer token.
python3 - "$ALERTS" "$OUT" "$failures" "$delay" "$reason" <<'PY'
import json,sys,datetime,os
path,out,failures,delay,reason=sys.argv[1:6]
try: j=json.load(open(out))
except Exception: j={}
alert={"schema":"mycelium.mcp.health.alert.v1","at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
 "ok":False,"failures":int(failures),"recovery_backoff_secs":int(delay),"reason":reason[:1000],
 "endpoint":j.get("endpoint"),"failed_steps":[{"name":s.get("name"),"error":s.get("error")} for s in j.get("steps",[]) if not s.get("ok")][:4]}
with open(path,"a") as f: f.write(json.dumps(alert,separators=(",",":"))+"\n")
PY
log "probe FAILED failures=$failures backoff=${delay}s reason=$reason"

# Auth/token failures are not fixed by restarting services. Alert and stop.
if [ "$auth" = "yes" ]; then
  log "auth failure; refusing automatic service restart"
  exit 1
fi

# Pulse uses probe-only so the dashboard has a heartbeat; the systemd timer is
# the independent recovery path and owns restart decisions.
for arg in "$@"; do
  if [ "$arg" = "--probe-only" ]; then
    log "probe-only failure; recovery left to the systemd watchdog"
    exit 1
  fi
done

# Recovery is only attempted after the bounded backoff, never in a tight loop.
if [ "$now" -lt "$next" ]; then
  log "recovery deferred until epoch $next"
  exit 1
fi

recover() {
  local unit=$1 url=$2 body=${3:-}
  local code
  if [ -n "$body" ]; then
    code=$(curl -sS -m 8 -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d "$body" "$url" 2>/dev/null || echo 000)
  else
    code=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || echo 000)
  fi
  if [ "$code" != "200" ]; then
    log "local check $url -> $code; restarting $unit"
    log "$(systemctl --user restart "$unit" 2>&1)"
    sleep 2
  fi
}

recover fpl-mcp-backend.service http://127.0.0.1:18796/health
recover fpl-mcp-oauth.service http://127.0.0.1:18805/health
recover theseus-native.service http://127.0.0.1:7920/acp '{"jsonrpc":"2.0","id":"watchdog","method":"session/list","params":{}}'

# Re-probe once after bounded recovery. The next timer tick will escalate.
node "$PROBE" "$@" >"$OUT.recheck" 2>>"$ERR"
rc2=$?
if [ $rc2 -eq 0 ]; then
  echo 0 >"$COUNTER"; rm -f "$NEXT"
  log "recovery succeeded"
  exit 0
fi
log "recovery did not restore the probe; next attempt in ${delay}s"
exit 1
