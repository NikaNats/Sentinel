#!/usr/bin/env bash
# Copyright (c) 2026 Sentinel contributors. Licensed under the Apache License, Version 2.0.
#
# chaos-provision.sh - provision the FULL Sentinel fail-closed stack in KinD
# for the Distributed Chaos Resilience Gate (used by chaos-gate.yml AND the
# Makefile chaos-* targets - keep both callers in sync).
#
# MODE:
#   stack (default): TLS secrets, runtime secrets, realm ConfigMap, all four
#       deployments (redis/postgres/keycloak 26.6.4 TLS/sentinel-api), EF
#       migrations for both contexts, API readiness wait.
#   mint:  Keycloak sentinel-gate client (PS256 + audience mapper) + gate-user
#       provisioning, then a DPoP-bound token pool (RFC 9449 cnf.jkt verified,
#       fail-close on unbounded tokens).
#   all:   stack then mint.
#
# ENV:
#   SENTINEL_API_IMAGE   local image tag to inject (default sentinel-api:chaos)
#   KEYCLOAK_URL         port-forward target (default https://localhost:8443)
#   KEYCLOAK_GATE_PASSWORD  must match the keycloak deployment env (default gate-pass)
#   MINT_COUNT           pool size (default 120)
#   EF_STARTUP           dotnet ef startup project (default samples/Sentinel.Sample.MinimalApi)
#
# Requires: kubectl, openssl, node, python3 (mint mode), dotnet (stack mode).
set -euo pipefail
export MSYS_NO_PATHCONV=1


REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

MODE="${MODE:-stack}"
SENTINEL_API_IMAGE="${SENTINEL_API_IMAGE:-sentinel-api:chaos}"
KEYCLOAK_URL="${KEYCLOAK_URL:-https://localhost:8443}"
KEYCLOAK_GATE_PASSWORD="${KEYCLOAK_GATE_PASSWORD:-gate-pass}"
MINT_COUNT="${MINT_COUNT:-120}"
EF_STARTUP="${EF_STARTUP:-samples/Sentinel.Sample.MinimalApi}"
NS=sentinel-prod
POOL_OUT="${POOL_OUT:-tests/load/chaos-dpop-pool.json}"

WORK="$(mktemp -d)"
FORWARD_PIDS=()
cleanup() {
  for pid in "${FORWARD_PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

start_forward() { # start_forward <namespace> <svc> <port>
  kubectl port-forward -n "$1" "svc/$2" "$3:$3" >/dev/null 2>&1 &
  FORWARD_PIDS+=("$!")
  sleep 2
}

provision_stack() {
  for ns in "$NS" keycloak; do
    kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f -
  done
  if [[ -n "${CHAOS_CRL_PATH:-}" ]]; then
    kubectl create configmap fixture-crl -n keycloak --from-file=ca.crl="$CHAOS_CRL_PATH"
    kubectl apply -n keycloak -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: fixture-crl
  labels: {app: fixture-crl}
spec:
  automountServiceAccountToken: false
  containers:
    - name: http
      image: busybox:1.37.0
      command: [httpd, -f, -p, "8080", -h, /public]
      securityContext:
        runAsUser: 65534
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: [ALL]}
      volumeMounts:
        - {name: crl, mountPath: /public, readOnly: true}
  volumes:
    - name: crl
      configMap: {name: fixture-crl}
EOF
    kubectl expose pod fixture-crl -n keycloak --port=8080
    kubectl wait -n keycloak --for=condition=Ready pod/fixture-crl --timeout=90s
  fi
  kubectl create secret generic keycloak-bootstrap -n keycloak \
    --from-literal=admin-username=admin --from-literal=admin-password=admin \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl create secret generic keycloak-gate -n keycloak \
    --from-literal=gate-password="$KEYCLOAK_GATE_PASSWORD" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  echo "==> [1/6] TLS secrets from infra/certs (repo CA)"
  kubectl create secret tls sentinel-keycloak-tls -n keycloak \
    --cert=infra/certs/keycloak.crt --key=infra/certs/keycloak.key \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl create secret generic sentinel-ca-bundle -n "$NS" \
    --from-file=ca.crt=infra/certs/ca.crt \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  # API serving cert signed by the repo CA (SAN covers the in-cluster DNS names).
  openssl ecparam -name secp384r1 -genkey -noout -out "$WORK/api.key" >/dev/null 2>&1
  openssl req -new -key "$WORK/api.key" -out "$WORK/api.csr" \
    -subj "/CN=sentinel-api/O=Sentinel Security/C=GE" >/dev/null 2>&1

  cat > "$WORK/api.ext" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = sentinel-api
DNS.2 = sentinel-api.sentinel-prod.svc
DNS.3 = sentinel-api.sentinel-prod.svc.cluster.local
DNS.4 = localhost
IP.1 = 127.0.0.1
EOF
  openssl x509 -req -in "$WORK/api.csr" -CA infra/certs/ca.crt -CAkey infra/certs/ca.key \
    -CAcreateserial -out "$WORK/api.crt" -days 30 -extfile "$WORK/api.ext" -sha256 >/dev/null 2>&1
  kubectl create secret tls sentinel-api-tls -n "$NS" \
    --cert="$WORK/api.crt" --key="$WORK/api.key" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  echo "==> [2/6] sentinel-runtime-secrets (match infra/k8s deployment env)"
  kubectl create secret generic sentinel-runtime-secrets -n "$NS" \
    --from-literal=postgres-connection-string="Host=postgres;Port=5432;Database=sentinel_dev;Username=postgres;Password=postgres;Timeout=1;Command Timeout=1;Cancellation Timeout=-1" \
    --from-literal=redis-connection-string="redis:6379" \
    --from-literal=keycloak-client-secret="gate-client-secret" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  echo "==> [3/6] sentinel-realm-config ConfigMap (--import-realm baseline)"
  kubectl create configmap sentinel-realm-config -n keycloak \
    --from-file=sentinel.json=infra/keycloak/realms/sentinel.json \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  echo "==> [4/6] redis / postgres / keycloak / sentinel-api deployments"
  python3 tests/scripts/chaos-manifest.py redis | kubectl apply -f -
  python3 tests/scripts/chaos-manifest.py postgres | kubectl apply -f -
  python3 tests/scripts/chaos-manifest.py keycloak | kubectl apply -f -
  kubectl -n "$NS" wait --for=condition=available deployment/redis --timeout=180s
  kubectl -n "$NS" wait --for=condition=available deployment/postgres --timeout=180s
  kubectl -n keycloak wait --for=condition=available deployment/keycloak --timeout=300s

  echo "==> [5/6] EF migrations (security + domain contexts)"
  start_forward "$NS" postgres 5432
  CONN="Host=localhost;Port=5432;Database=sentinel_dev;Username=postgres;Password=postgres"
  [ -f .config/dotnet-tools.json ] && dotnet tool restore >/dev/null
  dotnet restore Sentinel.slnx --locked-mode
  dotnet ef database update --framework net11.0 --project src/Sentinel.EntityFrameworkCore \
    --context SentinelSecurityDbContext --connection "$CONN"
  dotnet ef database update --framework net11.0 --project src/Sentinel.Infrastructure \
    --startup-project "$EF_STARTUP" --context SentinelDbContext --connection "$CONN"

  echo "==> [6/6] wait for sentinel-api readiness"
  kubectl create secret generic chaos-keys -n "$NS" \
    --from-literal=Sentinel__PrivacyPepper="$(openssl rand -base64 32)" \
    --from-literal=Cryptography__KeyRing__default="$(openssl rand -base64 32)" \
    --from-literal=Sentinel__Security__Captcha__SecretKey="$(openssl rand -base64 32)" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  python3 tests/scripts/chaos-manifest.py sentinel-api "$SENTINEL_API_IMAGE" | kubectl apply -f -
  kubectl -n "$NS" wait --for=condition=available deployment/sentinel-api --timeout=180s
  echo "OK: chaos stack provisioned (image=$SENTINEL_API_IMAGE)"
}

provision_keycloak_gate() {
  echo "==> provisioning sentinel-gate client + gate-user via Keycloak admin API"
  start_forward keycloak keycloak 8443

  ADMIN_TOKEN=$(curl -ksf -X POST \
    "$KEYCLOAK_URL/realms/master/protocol/openid-connect/token" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    -d "grant_type=password&client_id=admin-cli&username=admin&password=admin" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

  GATE_CLIENT_ID=$(curl -ksf "$KEYCLOAK_URL/admin/realms/sentinel/clients?clientId=sentinel-gate" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["id"] if d else "")')

  # sentinel-gate: PS256, confidential client_credentials (service account), DPoP-bound tokens, audience mapper
  # so the JWT's aud contains sentinel-api (Sentinel enforces Keycloak__Audience).
  CLIENT_JSON=$(jq --arg now "$(date +%s)" '(.protocolMappers[] | select(.name == "auth-time").config["claim.value"]) = $now' tests/scripts/chaos-client.json)
  if [ -z "$GATE_CLIENT_ID" ]; then
    curl -ksf -X POST "$KEYCLOAK_URL/admin/realms/sentinel/clients" \
      -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
      -d "$CLIENT_JSON" >/dev/null
    GATE_CLIENT_ID=$(curl -ksf "$KEYCLOAK_URL/admin/realms/sentinel/clients?clientId=sentinel-gate" \
      -H "Authorization: Bearer $ADMIN_TOKEN" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["id"] if d else "")')
    echo "created sentinel-gate client (id=$GATE_CLIENT_ID)"
  else
    MAPPER_NAME=$(curl -ksf "$KEYCLOAK_URL/admin/realms/sentinel/clients/$GATE_CLIENT_ID/protocol-mappers/models" \
      -H "Authorization: Bearer $ADMIN_TOKEN" \
      | python3 -c 'import json,sys; print(next((m["name"] for m in json.load(sys.stdin) if m["name"]=="sentinel-api-audience"), ""))')
    if [ -z "$MAPPER_NAME" ]; then
      curl -ksf -X POST "$KEYCLOAK_URL/admin/realms/sentinel/clients/$GATE_CLIENT_ID/protocol-mappers/models" \
        -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
        -d '{"name":"sentinel-api-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.custom.audience":"sentinel-api","access.token.claim":"true","id.token.claim":"false"}}' \
        >/dev/null
      echo "added sentinel-api-audience mapper to existing client"
    fi
  fi

  GATE_USER_ID=$(curl -ksf "$KEYCLOAK_URL/admin/realms/sentinel/users?username=gate-user" \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["id"] if d else "")')
  if [ -z "$GATE_USER_ID" ]; then
    curl -ksf -X POST "$KEYCLOAK_URL/admin/realms/sentinel/users" \
      -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
      -d "{\"username\":\"gate-user\",\"enabled\":true,\"emailVerified\":true,\"credentials\":[{\"type\":\"password\",\"value\":\"$KEYCLOAK_GATE_PASSWORD\",\"temporary\":false}]}" \
      >/dev/null
    echo "created gate-user"
  fi
}

mint_pool() {
  provision_keycloak_gate
  echo "==> minting DPoP-bound token pool (cnf.jkt, fail-close on unbounded)"
  NODE_EXTRA_CA_CERTS="$PWD/infra/certs/ca.crt" node tests/scripts/mint-dpop-pool.mjs \
    --count "$MINT_COUNT" \
    --out "$POOL_OUT" \
    --keycloak-url "$KEYCLOAK_URL" \
    --realm sentinel --client sentinel-gate \
    --client-secret gate-client-secret
  echo "OK: DPoP-bound pool written to $POOL_OUT"
}

case "$MODE" in
  stack) provision_stack ;;
  mint) mint_pool ;;
  all)
    provision_stack
    mint_pool
    ;;
  *)
    echo "unknown MODE=$MODE (stack|mint|all)" >&2
    exit 2
    ;;
esac
