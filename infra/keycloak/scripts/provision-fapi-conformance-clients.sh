#!/usr/bin/env bash
# Copyright (c) 2026 Sentinel contributors. Licensed under the Apache License, Version 2.0.
#
# provision-fapi-conformance-clients.sh - registers the OIDF Conformance clients
# in Keycloak with the exact FAPI 2.0 posture the suite exercises.
#
# The OIDF suite generates a per-plan signing keypair and uses private_key_jwt
# client authentication. Keycloak must trust those public keys BEFORE the plan
# starts - hence this hook is driven by run-fapi-conformance.sh (FAPI_PROVISION_HOOK),
# which passes the suite-extracted JWKS files as FAPI_CLIENT_JWKS/FAPI_CLIENT2_JWKS.
#
# TWO clients are registered (the suite tests client mixup attacks and requires
# distinct keys per client - see https://openid.net/certification/certification-fapi_op_testing/):
#   sentinel-fapi-conformance          (primary)
#   sentinel-fapi-conformance-mixup    (second client, different key)
#
# Required environment:
#   KC_ADMIN_URL         Keycloak base URL (e.g. https://keycloak.staging.sentinel.io)
#   KC_REALM             realm to provision into (default sentinel-dast)
#   KC_ADMIN_USER / KC_ADMIN_PASSWORD  or  KC_ADMIN_TOKEN (master realm)
#   FAPI_CLIENT_JWKS     path to the suite-generated public JWKS for client 1
#   FAPI_CLIENT2_JWKS    path to the suite-generated public JWKS for client 2
#   FAPI_CLIENT_ID / FAPI_CLIENT2_ID  client ids (defaults match run-fapi-conformance.sh)
#   KCADM_BIN            optional explicit path to kcadm.sh
#
# Requirements: python3 + the `cryptography` package (JWKS -> PEM conversion;
# preinstalled on GitHub-hosted ubuntu runners), or the Keycloak admin console
# for manual JWKS upload (see docs/OIDF_FAPI_CONFORMANCE_RUNBOOK.md).
set -euo pipefail

KC_ADMIN_URL="${KC_ADMIN_URL:?KC_ADMIN_URL is required}"
KC_REALM="${KC_REALM:-sentinel-dast}"
CLIENT_ID="${FAPI_CLIENT_ID:-sentinel-fapi-conformance}"
CLIENT2_ID="${FAPI_CLIENT2_ID:-sentinel-fapi-conformance-mixup}"
JWKS1="${FAPI_CLIENT_JWKS:?FAPI_CLIENT_JWKS is required}"
JWKS2="${FAPI_CLIENT2_JWKS:?FAPI_CLIENT2_JWKS is required}"

# Optional: trust the local CA that signs the dev Keycloak cert.
#   KC_TRUSTSTORE_HOST  host path to a PKCS12 truststore containing the CA
#                       (local: infra/fapi-conformance/certs/truststore.p12)
#   KC_TRUSTSTORE_PASS  truststore password (default sentinel-fapi)
KC_TRUSTSTORE_HOST="${KC_TRUSTSTORE_HOST:-}"
KC_TRUSTSTORE_PASS="${KC_TRUSTSTORE_PASS:-sentinel-fapi}"

KCADM="${KCADM_BIN:-kcadm.sh}"
DOCKER_FALLBACK="${DOCKER_FALLBACK:-}"
TRUSTSTORE_IN_CONTAINER="/truststore/truststore.p12"

# Keep the CLI session private to this run, including on shared Docker hosts.
cli=("$KCADM")
truststore="$KC_TRUSTSTORE_HOST"
if ! command -v "$KCADM" >/dev/null 2>&1; then
  if [[ "$DOCKER_FALLBACK" != true ]] || ! command -v docker >/dev/null; then
    echo "::error::Install kcadm.sh or enable DOCKER_FALLBACK=true." >&2
    exit 1
  fi
  session=$(docker volume create)
  trap 'docker volume rm "$session" >/dev/null' EXIT
  network=host
  if [[ "${FAPI_MODE:-}" == local && ( "$KC_REALM" == sentinel-fapi || "$KC_REALM" == sentinel-fapi-mtls ) ]]; then
    network=container:fapi-keycloak
  fi
  cli=(docker run --rm -i -u root --network "$network" -v "$session:/root/.keycloak")
  if [[ -n "$KC_TRUSTSTORE_HOST" ]]; then
    if [[ -n "${MSYSTEM:-}" ]]; then
      KC_TRUSTSTORE_HOST=$(cygpath -am "$KC_TRUSTSTORE_HOST")
    fi
    truststore="$TRUSTSTORE_IN_CONTAINER"
    cli+=(-v "$KC_TRUSTSTORE_HOST:$truststore:ro" -e "KC_CLI_TRUSTSTORE=$truststore" -e "KC_CLI_TRUSTSTORE_PASSWORD=$KC_TRUSTSTORE_PASS")
  fi
  cli+=(--entrypoint /opt/keycloak/bin/kcadm.sh quay.io/keycloak/keycloak:26.6.4)
fi
KC_TRUST_ARGS=()
if [[ -n "$truststore" ]]; then
  KC_TRUST_ARGS=(--truststore "$truststore" --trustpass "$KC_TRUSTSTORE_PASS")
fi
kcadm() { MSYS_NO_PATHCONV=1 "${cli[@]}" "$@" "${KC_TRUST_ARGS[@]}"; }

# Runner IDs are assigned after provisioning. Limit callbacks to this suite's test path.
suite="${FAPI_SUITE_URL:?Set FAPI_SUITE_URL to the HTTPS suite origin}"
if [[ ! "$suite" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9._~/-]*)?$ ]]; then
  echo "::error::Invalid suite origin" >&2
  exit 1
fi
callback="${suite%/}/test/*"

# python3 is a Windows Store alias stub under Git Bash; prefer the real interpreter.
if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
  PYTHON_CMD="python3"
else
  PYTHON_CMD="python"
fi

# JWKS -> SPKI PEM for the Keycloak static public-key attribute
# (clientAuthenticatorType=client-jwt accepts a PEM public key via the REST API).
if ! $PYTHON_CMD -c "import cryptography" >/dev/null 2>&1; then
  echo "::warning::Python 'cryptography' package missing - attempting pip3 install" >&2
  if ! pip3 install --quiet cryptography; then
    echo "::error::Failed to install 'cryptography'. Run the provisioner manually with a prepared PEM (see docs/OIDF_FAPI_CONFORMANCE_RUNBOOK.md)." >&2
    exit 1
  fi
fi

convert_jwks_to_pem() {
  $PYTHON_CMD - "$1" <<'PY'
import base64, json, sys
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import serialization

def b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

with open(sys.argv[1], "r") as f:
    jwks = json.load(f)
keys = jwks.get("keys", [])
if not keys:
    raise SystemExit("JWKS contains no keys")
key = keys[0]
if key["kty"] == "RSA":
    pub = rsa.RSAPublicNumbers(int.from_bytes(b64u(key["e"]), "big"),
                               int.from_bytes(b64u(key["n"]), "big")).public_key()
elif key["kty"] == "EC":
    crv = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1}[key["crv"]]
    pub = ec.EllipticCurvePublicNumbers(
        int.from_bytes(b64u(key["x"]), "big"),
        int.from_bytes(b64u(key["y"]), "big"), crv()).public_key()
else:
    raise SystemExit(f"Unsupported JWK kty: {key['kty']}")
print(pub.public_bytes(serialization.Encoding.PEM,
                       serialization.PublicFormat.SubjectPublicKeyInfo).decode())
PY
}

provision_client() {
  local client_id="$1" jwks_file="$2" pem kid
  echo "==> provisioning client '${client_id}' in realm '${KC_REALM}'"
  [ -s "$jwks_file" ] || { echo "::error::JWKS file empty/missing: $jwks_file" >&2; exit 1; }
  pem=$(convert_jwks_to_pem "$jwks_file")
  kid=$(jq -er '.keys[0].kid | select(type == "string" and length > 0)' "$jwks_file")
  kid=${kid%$'\r'}

  local existing
  existing=$(kcadm get clients -r "$KC_REALM" -q clientId="$client_id" 2>/dev/null | \
    $PYTHON_CMD -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["id"] if d else "")' 2>/dev/null || echo "")

  local body
  body=$(jq -n \
    --arg clientId "$client_id" \
    --arg callback "$callback" \
    --arg kid "$kid" \
    --arg pem "$pem" \
    '{clientId:$clientId, name:"OIDF FAPI 2.0 Conformance client", enabled:true, publicClient:false,
      standardFlowEnabled:true, serviceAccountsEnabled:false, directAccessGrantsEnabled:false,
      clientAuthenticatorType:"client-jwt",
      redirectUris:[$callback],
      attributes:{
        "jwt.credential.public.key":$pem,
        "jwt.credential.kid":$kid,
        "token.endpoint.auth.signing.alg":"PS256",
        "dpop.bound.access.tokens":"true",
        "pkce.code.challenge.method":"S256",
        "require.pushed.authorization.requests":"true"}}')

  if [[ "${FAPI_MODE:-}" == local && ( "$KC_REALM" == sentinel-fapi || "$KC_REALM" == sentinel-fapi-mtls ) ]]; then
    # Pin signing explicitly. Keycloak's blanket signing defaults would also
    # opt the clients into JWT UserInfo without a negotiated signing algorithm.
    body=$(jq -c '.attributes += {
      "id.token.signed.response.alg":"PS256",
      "access.token.signed.response.alg":"PS256",
      "request.object.signature.alg":"PS256"
    } | .protocolMappers = [
      {name:"minimal-id",protocol:"openid-connect",protocolMapper:"sentinel-fapi-minimal-id",config:{}},
      {name:"sentinel-api-audience",protocol:"openid-connect",
       protocolMapper:"oidc-audience-mapper",config:{"included.custom.audience":"sentinel-api",
       "access.token.claim":"true","id.token.claim":"false"}},
      {name:"sentinel-acr",protocol:"openid-connect",protocolMapper:"oidc-acr-mapper",
       config:{"access.token.claim":"true","id.token.claim":"true"}}
    ]' <<< "$body")
  fi
  if [[ "${FAPI_MODE:-}" == local && "$KC_REALM" == sentinel-fapi-mtls ]]; then
    body=$(jq -c '.attributes += {"dpop.bound.access.tokens":"false",
      "tls.client.certificate.bound.access.tokens":"true"}' <<< "$body")
  fi
  if [ -n "$existing" ]; then
    echo "    client exists (${existing}) - updating FAPI attributes"
    kcadm update "clients/$existing" -r "$KC_REALM" -b "$body"
  else
    kcadm create clients -r "$KC_REALM" -b "$body"
  fi
  echo "    client '${client_id}' configured (PS256 private_key_jwt + PKCE S256 + PAR required)"
}

echo "==> authenticating kcadm against ${KC_ADMIN_URL}"
if [ -n "${KC_ADMIN_TOKEN:-}" ]; then
  kcadm config credentials --server "$KC_ADMIN_URL" --realm master --token "$KC_ADMIN_TOKEN" >/dev/null
else
  kcadm config credentials --server "$KC_ADMIN_URL" --realm master --user "$KC_ADMIN_USER" --password "$KC_ADMIN_PASSWORD" >/dev/null
fi

if [[ "${FAPI_MODE:-}" == local && ( "$KC_REALM" == sentinel-fapi || "$KC_REALM" == sentinel-fapi-mtls ) ]]; then
  [[ "$KC_ADMIN_URL" == https://localhost:8445 ]] || exit 1
  # A disposable fixture only. Keep the DAST realm's separate nonce policy intact.
  if ! kcadm get "realms/$KC_REALM" --fields realm >/dev/null 2>&1; then
    [[ $(<artifacts/local-check/introspection.secret) =~ ^[a-f0-9]{64}$ ]] || exit 1
    jq -c --arg realm "$KC_REALM" --rawfile secret artifacts/local-check/introspection.secret '
      .realm = $realm |
      .displayName = "Sentinel FAPI (synthetic data only)" |
      .users = [.users[0]] |
      .clients = [{clientId:"sentinel-api",clientAuthenticatorType:"client-secret",
        secret:($secret | rtrimstr("\n")),publicClient:false,standardFlowEnabled:false,
        implicitFlowEnabled:false,directAccessGrantsEnabled:false,serviceAccountsEnabled:false}] |
      # Bind the synthetic user properties in their respective OIDC scopes.
      (.clientScopes[] | select(.name=="profile") | .protocolMappers) |=
        (. + [(.[] | select(.name=="username")) as $base |
          ["given_name","family_name"][] as $claim |
          $base | .name=$claim | .config["claim.name"]=$claim]) |
      (.clientScopes[] | select(.name=="profile" or .name=="email") |
        .protocolMappers[] | select(.protocolMapper=="oidc-usermodel-property-mapper") |
        .config) |= (.["user.attribute"] = ({
          preferred_username:"username",given_name:"firstName",family_name:"lastName",
          email:"email",email_verified:"emailVerified"
        }[.["claim.name"]])) |
      # Set the Keycloak UserInfo flag independently of ID-token inclusion.
      (.clientScopes[] | select(.name=="profile" or .name=="email") |
        .protocolMappers[].config) |=
        (del(.["user.info.token.claim"]) | .["userinfo.token.claim"]="true") |
      # Keep email out of ID tokens for openid profile requests.
      (.clientScopes[] | select(.name=="email") | .protocolMappers[] |
        .config["id.token.claim"]) = "false" |
      # FAPI 2.0 5.3.2.1(9): confidential, sender-constrained clients retry refresh.
      .revokeRefreshToken = false |
      if $realm == "sentinel-fapi-mtls" then
        .clientProfiles.profiles[0].executors |= map(select(.executor != "dpop-bind-enforcer"))
      else . end |
      .clientProfiles.profiles[0].executors |=
        (map(select(.executor != "secure-session" and .executor != "secure-signature-algorithm")) + [
          {executor:"secure-client-authentication-assertion",configuration:{}},
          {executor:"secure-signature-algorithm-signed-jwt",configuration:{}},
          {executor:"reject-implicit-grant",configuration:{"auto-configure":true}}
        ])
    ' infra/keycloak/realms/sentinel-dast.json | kcadm create realms -f -
  fi
fi

provision_client "$CLIENT_ID" "$JWKS1"
provision_client "$CLIENT2_ID" "$JWKS2"

echo "==> conformance clients provisioned for $callback"
