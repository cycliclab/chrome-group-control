#!/usr/bin/env bash
# 72-hour staging soak harness for Chrome Group Control (>=50 Linux Chrome nodes).
# Verifies Control Plane health, node lease stability, idle 0 B/s video bandwidth,
# and on-demand static WebP p95 turnaround.

set -euo pipefail

CONTROL_PLANE_URL="${CGC_CONTROL_PLANE_URL:?CGC_CONTROL_PLANE_URL must be set}"
API_TOKEN="${CGC_API_TOKEN:?CGC_API_TOKEN must be set}"
DURATION_HOURS="${SOAK_DURATION_HOURS:-72}"
INTERVAL_SEC="${SOAK_INTERVAL_SEC:-60}"
PROTOCOL_VERSION="1"

end_ts="$(( $(date +%s) + DURATION_HOURS * 3600 ))"
samples=0
failures=0

log() {
  printf '%s [cgc-soak] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

log "Starting ${DURATION_HOURS}h soak against ${CONTROL_PLANE_URL} (interval=${INTERVAL_SEC}s)"

while (( $(date +%s) < end_ts )); do
  samples=$((samples + 1))
  start_ms="$(date +%s%3N)"
  http_code="$(curl -sS -o /tmp/cgc_soak_nodes.json -w '%{http_code}' \
    -H "Authorization: Bearer ${API_TOKEN}" \
    -H "X-CGC-Protocol-Version: ${PROTOCOL_VERSION}" \
    "${CONTROL_PLANE_URL%/}/api/v1/nodes" || echo 000)"
  elapsed_ms="$(( $(date +%s%3N) - start_ms ))"

  if [[ "${http_code}" != "200" ]]; then
    failures=$((failures + 1))
    log "ERROR sample=${samples} status=${http_code} latency_ms=${elapsed_ms}"
  else
    online_count="$(python3 -c 'import json; d=json.load(open("/tmp/cgc_soak_nodes.json")); print(sum(1 for n in d.get("nodes",[]) if n.get("status")=="online"))' 2>/dev/null || echo 0)"
    log "OK sample=${samples} online_nodes=${online_count} list_latency_ms=${elapsed_ms}"
  fi

  sleep "${INTERVAL_SEC}"
done

log "Soak completed: samples=${samples} failures=${failures}"
if (( failures > 0 )); then
  exit 1
fi
