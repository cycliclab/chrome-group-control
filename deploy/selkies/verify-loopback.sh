#!/usr/bin/env bash
set -euo pipefail

# Verifies that Selkies and cgc-node-agent listen strictly on loopback
# (127.0.0.1 / [::1]) and that the local Selkies health endpoint responds.

SELKIES_HEALTH_URL="${SELKIES_HEALTH_URL:-http://127.0.0.1:8082/healthz}"
SELKIES_PORT="${SELKIES_PORT:-8082}"
PROCESS_PATTERN="${PROCESS_PATTERN:-selkies|cgc-node-agent}"
CURL_TIMEOUT_SEC="${CURL_TIMEOUT_SEC:-5}"
REQUIRE_MATCH="${REQUIRE_MATCH:-1}"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

info() {
  echo "INFO: $*"
}

command -v ss >/dev/null 2>&1 || fail "ss (iproute2) is required but not found"
command -v curl >/dev/null 2>&1 || fail "curl is required but not found"

# Refuse to probe a non-loopback health URL.
case "$SELKIES_HEALTH_URL" in
  http://127.0.0.1:*|https://127.0.0.1:*|http://\[::1\]:*|https://\[::1\]:*)
    ;;
  *)
    fail "SELKIES_HEALTH_URL must target loopback (127.0.0.1 or [::1]), got: $SELKIES_HEALTH_URL"
    ;;
esac

ss_output="$(ss -tulnp)" || fail "failed to inspect listening sockets via ss -tulnp"

matched_count=0
violations=0

is_strict_loopback() {
  local endpoint="$1"
  local addr="${endpoint%:*}"
  addr="${addr#[}"
  addr="${addr%]}"

  local base="$addr"
  local iface=""
  if [[ "$addr" == *"%"* ]]; then
    base="${addr%%\%*}"
    iface="${addr#*\%}"
  fi

  if [[ "$base" != "127.0.0.1" && "$base" != "::1" ]]; then
    return 1
  fi
  if [[ -n "$iface" && "$iface" != "lo" ]]; then
    return 1
  fi
  return 0
}

while IFS= read -r line; do
  [[ -z "$line" || "$line" == Netid* ]] && continue

  local_endpoint="$(awk '{print $5}' <<<"$line")"
  local_port="${local_endpoint##*:}"

  if printf '%s\n' "$line" | grep -Eqi "users:.*(${PROCESS_PATTERN})"; then
    matched_count=$((matched_count + 1))
    if is_strict_loopback "$local_endpoint"; then
      info "OK loopback listener: $local_endpoint"
    else
      echo "VIOLATION: non-loopback listener for target process: $line" >&2
      violations=$((violations + 1))
    fi
  elif [[ "$local_port" == "$SELKIES_PORT" ]]; then
    if ! is_strict_loopback "$local_endpoint"; then
      echo "VIOLATION: non-loopback listener on Selkies port $SELKIES_PORT: $line" >&2
      violations=$((violations + 1))
    fi
  fi
done <<<"$ss_output"

if [[ "$violations" -gt 0 ]]; then
  fail "detected $violations non-loopback listener violation(s)"
fi

if [[ "$REQUIRE_MATCH" == "1" && "$matched_count" -eq 0 ]]; then
  fail "no listening sockets matched process pattern '(${PROCESS_PATTERN})' (run with sufficient privilege for ss -p)"
fi

info "Checking Selkies loopback health endpoint: $SELKIES_HEALTH_URL"
http_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$CURL_TIMEOUT_SEC" "$SELKIES_HEALTH_URL")" \
  || fail "Selkies health check request failed: $SELKIES_HEALTH_URL"

if [[ "$http_code" != "200" ]]; then
  fail "Selkies health endpoint returned HTTP $http_code (expected 200)"
fi

info "PASS: all matched listeners are strictly loopback and Selkies health check returned HTTP 200"
