#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export MSYS_NO_PATHCONV=1
work=$(mktemp -d .resource.XXXXXXXX)
trap 'rm -f "$work/request.csr" "$work/extensions"; rmdir "$work"' EXIT
issue_leaf() {
  local name=$1 subject=$2 usage=$3
  printf '%s\n' "subjectAltName=DNS:$subject" 'basicConstraints=critical,CA:FALSE' \
    'authorityKeyIdentifier=keyid,issuer' 'subjectKeyIdentifier=hash' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    "extendedKeyUsage=$usage" > "$work/extensions"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$name.key" \
    -subj "/CN=$subject" -out "$work/request.csr"
  openssl x509 -req -in "$work/request.csr" -CA ca.crt -CAkey ca.key \
    -set_serial "0x$(openssl rand -hex 16)" -days 30 -sha256 \
    -extfile "$work/extensions" -out "$name.crt"
  # Non-root Keycloak reads the public proxy certificate across a bind mount.
  chmod 644 "$name.crt"
  openssl verify -CAfile ca.crt -verify_hostname "$subject" "$name.crt"
}
issue_leaf resource sentinel-api serverAuth
issue_leaf mtls-token mtls-token serverAuth
issue_leaf mtls-proxy sentinel-proxy clientAuth
issue_leaf mtls-client2 sentinel-client2 clientAuth
issue_leaf mtls-client sentinel-client clientAuth
