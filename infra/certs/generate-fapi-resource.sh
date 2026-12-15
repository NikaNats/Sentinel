#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export MSYS_NO_PATHCONV=1
work=$(mktemp -d .resource.XXXXXXXX)
trap 'rm -f "$work/request.csr" "$work/extensions"; rmdir "$work"' EXIT
printf '%s\n' 'subjectAltName=DNS:sentinel-api' 'basicConstraints=critical,CA:FALSE' \
  'extendedKeyUsage=serverAuth' > "$work/extensions"
openssl req -new -newkey rsa:2048 -nodes -keyout resource.key \
  -subj '/CN=sentinel-api' -out "$work/request.csr"
openssl x509 -req -in "$work/request.csr" -CA ca.crt -CAkey ca.key \
  -set_serial "0x$(openssl rand -hex 16)" -days 30 -sha256 \
  -extfile "$work/extensions" -out resource.crt
openssl verify -CAfile ca.crt -verify_hostname sentinel-api resource.crt
