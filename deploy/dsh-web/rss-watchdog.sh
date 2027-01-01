#!/usr/bin/env bash
# RSS memory watermark watchdog for Headless `dsh web` (mitigates V8 heap OOM #16511).
# Designed to be run via systemd timer or cron (e.g. every 2 minutes).
# Because the DSH thin client is 100% stateless, restarting `dsh-web.service`
# interrupts zero in-flight Chrome node tasks on the Cloud Control Plane.

set -euo pipefail

UNIT_NAME="${DSH_WATCHDOG_UNIT:-dsh-web.service}"
WARN_MIB="${DSH_RSS_WARN_MIB:-1280}"
RESTART_MIB="${DSH_RSS_RESTART_MIB:-1536}"
IDLE_WINDOW_START_HOUR="${DSH_IDLE_START_HOUR:-0}"
IDLE_WINDOW_END_HOUR="${DSH_IDLE_END_HOUR:-23}"
FORCE_RESTART_MIB="${DSH_RSS_FORCE_MIB:-1800}"

log() {
  printf '%s [dsh-rss-watchdog] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

main_pid="$(systemctl show -p MainPID --value "${UNIT_NAME}" 2>/dev/null || echo 0)"
if [[ -z "${main_pid}" || "${main_pid}" == "0" ]]; then
  log "Unit ${UNIT_NAME} is not running (MainPID=0); skipping."
  exit 0
fi

if [[ ! -r "/proc/${main_pid}/status" ]]; then
  log "Cannot read /proc/${main_pid}/status; skipping."
  exit 0
fi

rss_kib="$(awk '/^VmRSS:/ { print $2 }' "/proc/${main_pid}/status" || echo 0)"
rss_mib="$(( rss_kib / 1024 ))"
current_hour="$(date -u +%H | sed 's/^0//')"
current_hour="${current_hour:-0}"

in_idle_window=0
if (( IDLE_WINDOW_START_HOUR <= IDLE_WINDOW_END_HOUR )); then
  if (( current_hour >= IDLE_WINDOW_START_HOUR && current_hour <= IDLE_WINDOW_END_HOUR )); then
    in_idle_window=1
  fi
else
  if (( current_hour >= IDLE_WINDOW_START_HOUR || current_hour <= IDLE_WINDOW_END_HOUR )); then
    in_idle_window=1
  fi
fi

if (( rss_mib >= FORCE_RESTART_MIB )); then
  log "CRITICAL: ${UNIT_NAME} PID=${main_pid} RSS=${rss_mib}MiB >= force threshold ${FORCE_RESTART_MIB}MiB; triggering immediate graceful restart."
  systemctl restart "${UNIT_NAME}"
  exit 0
fi

if (( rss_mib >= RESTART_MIB )); then
  if (( in_idle_window == 1 )); then
    log "RESTART: ${UNIT_NAME} PID=${main_pid} RSS=${rss_mib}MiB >= ${RESTART_MIB}MiB within idle window; restarting ${UNIT_NAME}."
    systemctl restart "${UNIT_NAME}"
  else
    log "WARN: ${UNIT_NAME} PID=${main_pid} RSS=${rss_mib}MiB >= ${RESTART_MIB}MiB outside idle window (${IDLE_WINDOW_START_HOUR}-${IDLE_WINDOW_END_HOUR} UTC); deferring restart."
  fi
  exit 0
fi

if (( rss_mib >= WARN_MIB )); then
  log "WARN: ${UNIT_NAME} PID=${main_pid} RSS=${rss_mib}MiB >= warn threshold ${WARN_MIB}MiB."
else
  log "OK: ${UNIT_NAME} PID=${main_pid} RSS=${rss_mib}MiB (warn=${WARN_MIB}MiB, restart=${RESTART_MIB}MiB)."
fi
