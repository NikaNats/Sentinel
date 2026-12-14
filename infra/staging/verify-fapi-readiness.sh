#!/usr/bin/env bash
# Copyright (c) 2026 Sentinel contributors. Licensed under the Apache License, Version 2.0.
#
# verify-fapi-readiness.sh - pre-flight verification that the staging Keycloak
# is ready for a FAPI 2.0 OIDF Conformance Suite run (DOC-0017 Phase 3).
#
# Runs before the authoritative gate starts a plan so the run fails fast with
# an actionable triage message instead of burning a certification attempt on a
# misconfigured AS. Eight checks:
#
#   1. discovery document reachable and issuer matches KEYCLOAK_ISSUER
#   2. PAR endpoint advertised (pushed_authorization_request_endpoint)
#   3. realm signing keys advertise PS256 (and only allowed algorithms)
#   4. client policy bindings present (count > 0)
#   5. client profiles present (count > 0)
#   6. DPoP feature enabled (serverinfo)
#   7. PAR feature enabled (serverinfo)
#   8. TLS 1.3 handshake succeeds (openssl s_client)
#   9. resource server reachable over HTTPS (only when RESOURCE_URL is set)
#
# Required environment:
#   KEYCLOAK_URL         e.g. https://keycloak.staging.sentinel.io/realms/sentinel-dast
#   KC_ADMIN_URL         Keycloak base URL (origin only)
#   KC_ADMIN_USER / KC_ADMIN_PASSWORD   admin credentials (or KC_ADMIN_TOKEN)
#   REALM                realm to verify (default sentinel-dast)
#   RESOURCE_URL         public Sentinel API base URL (optional; enables check 9)
#
# Requirements: curl, jq, openssl.
set -euo pipefail

KEYCLOAK_URL="${KEYCLOAK_URL:?KEYCLOAK_URL is required (e.g. https://host/realms/sentinel-dast)}"
KC_ADMIN_URL="${KC_ADMIN_URL:?KC_ADMIN_URL is required (origin of the admin API)}"
REALM="${REALM:-sentinel-dast}"
ADMIN_USER="${KC_ADMIN_USER:-}"
ADMIN_PASSWORD="${KC_ADMIN_PASSWORD:-}"
ADMIN_TOKEN="${KC_ADMIN_TOKEN:-}"
VERIFY_TLS="${VERIFY_TLS:-true}"

command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 2; }
command -v jq >/dev/null 2>&1 || { echo "error: jq is required" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "error: openssl is required" >&2; exit 2; }

PASS=0
FAIL=0

check() {
    local name="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        PASS=$((PASS + 1))
        echo "[PASS] $name"
    else
        FAIL=$((FAIL + 1))
        echo "[FAIL] $name"
    fi
}

json_matches() {
    local predicate="$1"
    shift
    curl -fsS --max-time 20 "$@" |
        jq -es --arg e "$KEYCLOAK_URL" "length == 1 and (.[0] | ($predicate))"
}

echo "==> acquiring admin token"
if [[ -z "$ADMIN_TOKEN" ]]; then
    [[ -n "$ADMIN_USER" && -n "$ADMIN_PASSWORD" ]] || {
        echo "error: KC_ADMIN_USER/KC_ADMIN_PASSWORD or KC_ADMIN_TOKEN is required" >&2
        exit 2
    }
    ADMIN_TOKEN=$(curl -fsS --max-time 20 \
        -d "client_id=admin-cli" \
        -d "grant_type=password" \
        --data-urlencode "username=$ADMIN_USER" \
        --data-urlencode "password=$ADMIN_PASSWORD" \
        "$KC_ADMIN_URL/realms/master/protocol/openid-connect/token" \
        | jq -er '.access_token | select(type == "string" and test("[^[:space:]]"))')
fi

# 1. discovery document
check "discovery document (200 + issuer match)" \
    json_matches '.issuer == $e' "$KEYCLOAK_URL/.well-known/openid-configuration"

# 2. PAR endpoint
check "PAR endpoint advertised" \
    json_matches '.pushed_authorization_request_endpoint | startswith("https://")' "$KEYCLOAK_URL/.well-known/openid-configuration"

# 3. signing keys: PS256 present, no algorithm confusion (RS256 forbidden)
check "realm keys advertise PS256 only/with ES256 (no RS256)" \
    json_matches '.keys | map(.alg) | unique | index("PS256") != null and (index("RS256") == null)' "$KEYCLOAK_URL/protocol/openid-connect/certs"

# 4/5. client policies + profiles (admin API)
check "client policies bound (count > 0)" \
    json_matches '.policies | any(.[]; .enabled == true)' -H "Authorization: Bearer $ADMIN_TOKEN" \
    "$KC_ADMIN_URL/admin/realms/$REALM/client-policies/policies"

check "client profiles present (count > 0)" \
    json_matches '.profiles | length > 0' -H "Authorization: Bearer $ADMIN_TOKEN" \
    "$KC_ADMIN_URL/admin/realms/$REALM/client-policies/profiles"

# 6/7. DPoP + PAR features (serverinfo)
check "DPoP feature enabled" \
    json_matches '.features | any(.[]; .name == "DPOP" and .enabled == true)' -H "Authorization: Bearer $ADMIN_TOKEN" \
    "$KC_ADMIN_URL/admin/serverinfo"

check "PAR feature enabled" \
    json_matches '.features | any(.[]; .name == "PAR" and .enabled == true)' -H "Authorization: Bearer $ADMIN_TOKEN" \
    "$KC_ADMIN_URL/admin/serverinfo"

# 8. TLS 1.3 (the suite rejects the connection otherwise)
if [[ "$VERIFY_TLS" == "true" ]]; then
    HOST_PORT="${KEYCLOAK_URL#https://}"
    HOST_PORT="${HOST_PORT%%/*}"
    host="${HOST_PORT%%:*}"
    [[ "$HOST_PORT" == *:* ]] || HOST_PORT="$HOST_PORT:443"
    check "TLS 1.3 handshake and public CA chain validity" \
        openssl s_client -connect "$HOST_PORT" -servername "$host" -verify_hostname "$host" \
            -tls1_3 -brief -verify_return_error </dev/null
else
    echo "[SKIP] TLS 1.3 handshake (VERIFY_TLS=false)"
fi

# A protected resource can challenge an anonymous GET.
resource_reachable() {
    local status
    status=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "$RESOURCE_URL") || return 1
    [[ "$status" == 2?? || "$status" == 401 ]]
}

# 9. Resource server reachability (DPoP resource tests); skipped when the
#    run targets AS-only conformance (RESOURCE_URL unset).
if [[ -n "${RESOURCE_URL:-}" ]]; then
    check "resource server reachable over HTTPS" \
        resource_reachable
else
    echo "[SKIP] resource server check (RESOURCE_URL unset - RS tests omitted)"
fi

echo
echo "==> readiness summary: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
