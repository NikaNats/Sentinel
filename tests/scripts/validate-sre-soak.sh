#!/usr/bin/env bash
# Copyright (c) 2026 Sentinel contributors. Licensed under the Apache License, Version 2.0.
#
# SRE Verification Gate: validates Memory, Sockets, and Latency SLAs after
# soak / spike / capacity runs, using REAL Sentinel OTel metric names.
#
# INPUTS:
#   $1 : k6 summary JSON (--summary-export) - the suite's own counters
#        (sentinel_socket_exhaustion_errors, sentinel_completed_requests,
#         sentinel_dpop_gen_duration_ms) are authoritative for load-side health.
#   --smoke          second argument for the isolated CI job without Prometheus
#   PROM_URL         Prometheus base (default http://prometheus.monitoring.svc.cluster.local:9090)
#   NAMESPACE        (unused here, reserved)
#   INFO: use awk for all float comparisons - `(( bc ))` cannot parse "0.5"
#         and crashes (the original 2026 guide's script was fatally broken).
#
# GATE-OUTCOMES:
#   exit 0 = selected checks passed
#   exit 1 = an SRE gate failed
set -euo pipefail

SUMMARY_FILE="${1:-}"
: "${PROM_URL:=http://prometheus.monitoring.svc.cluster.local:9090}"

if [ -z "$SUMMARY_FILE" ] || [ ! -f "$SUMMARY_FILE" ]; then
  echo "usage: $0 <k6-summary.json>" >&2
  echo "  (run k6 with --summary-export first)" >&2
  exit 2
fi

fail() { echo "SRE GATE FAILED: $*" >&2; exit 1; }
ok() { echo "SRE GATE OK: $*"; }

echo "=== Sentinel SRE Post-Test Health Analysis ==="

# --- 1. k6-side counters (authoritative, from the exported summary) ---
metric_value() {
  node "$(dirname "$0")/sre-summary-metric.mjs" "$SUMMARY_FILE" "$1" count | tr -d '\r'
}

SOCKET_ERRORS=$(metric_value sentinel_socket_exhaustion_errors)
COMPLETED=$(metric_value sentinel_completed_requests)
[[ "$COMPLETED" =~ ^[1-9][0-9]*$ ]] || fail "Missing or invalid completed request count"
[[ "$SOCKET_ERRORS" == 0 ]] || fail "Unexpected response or transport errors: $SOCKET_ERRORS"
ok "$COMPLETED completed requests, zero unexpected responses or transport errors."

if [[ "${2:-}" == --smoke ]]; then
  [[ "$COMPLETED" -ge 60000 ]] || fail "Incomplete CI workload"
  echo "CI smoke only. Production telemetry checks were not run."
  exit 0
fi

# Use the worst series. Empty vectors, missing data and non-finite values
# must block production evidence, even when Prometheus returns HTTP 200.
verify_metric() {
  local label="$1" limit="$2" query="$3" value
  value=$(curl -fsSG --max-time 10 "${PROM_URL}/api/v1/query" --data-urlencode "query=$query" |
    jq -er 'select(.status == "success") | .data.result | select(length > 0)
      | map(.value[1] | tonumber | if isfinite and (isnan|not) then . else error("invalid value") end) | max') \
    || fail "Missing or invalid Prometheus data for $label"
  awk -v actual="$value" -v limit="$limit" 'BEGIN { exit !(actual <= limit) }' \
    || fail "$label exceeds $limit ($value)"
  ok "$label = $value (limit $limit)"
}

verify_metric "Memory slope (bytes/s)" 1000 'deriv(container_memory_working_set_bytes{container="sentinel-api"}[12h])'
verify_metric "Validation p99 (seconds)" 0.050 'histogram_quantile(0.99, sum(rate(auth_token_validation_duration_seconds_bucket[5m])) by (le))'
verify_metric "DPoP failures (5m)" 1000 'sum(increase(auth_dpop_failures_total[5m]))'
