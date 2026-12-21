#!/usr/bin/env bash
# Runs the OpenID Foundation's Shared Signals receiver plans against Sentinel.
# Needs Linux with Docker (host networking), OpenSSL, a JDK keytool and the .NET SDK.
# Everything listens on localhost; keys are generated per run and removed at the end.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

# The same image as infra/fapi-conformance/docker-compose.yml.
SUITE_IMAGE=registry.gitlab.com/openid/conformance-suite:release-v5.3.5@sha256:576ad9d6ea4230a6d58623a03c17c74e2ae1438cceec252f8721daa53a705961
export ARTIFACTS_DIR="${ARTIFACTS_DIR:-artifacts/ssf}"
export SUITE_URL=https://localhost:8443
work=$(mktemp -d)
chmod 755 "$work"
mkdir -p "$ARTIFACTS_DIR"

cleanup() {
  docker logs ssf-suite > "$ARTIFACTS_DIR/suite.log" 2>&1 || true
  docker rm -f ssf-suite ssf-mongo ssf-redis > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$work/tls.key" -out "$work/tls.crt" 2> /dev/null
password=$(openssl rand -hex 16)
openssl pkcs12 -export -name suite -inkey "$work/tls.key" -in "$work/tls.crt" -out "$work/key.p12" -passout "pass:$password"
keytool -importcert -noprompt -alias localhost -file "$work/tls.crt" -keystore "$work/trust.p12" \
  -storetype PKCS12 -storepass "$password" 2> /dev/null
# The suite's container runs as another user. The files are for this run only.
chmod 644 "$work"/*

docker run -d --name ssf-mongo --network host mongo:7 --bind_ip 127.0.0.1 > /dev/null
docker run -d --name ssf-redis --network host redis:7.4-alpine --bind 127.0.0.1 > /dev/null
docker run -d --name ssf-suite --network host -v "$work:/tls:ro" \
  -e MONGO_URI=mongodb://127.0.0.1:27017 \
  -e OPENID_MONGODB_TARGETFEATURECOMPATIBILITYVERSION=7.0 \
  -e SERVER_PORT=8443 -e BASE_URL="$SUITE_URL" \
  -e SPRING_PROFILES_ACTIVE=dev \
  -e OIDC_GITLAB_CLIENTID=unused -e OIDC_GITLAB_SECRET=unused \
  -e OIDC_GOOGLE_CLIENTID=unused -e OIDC_GOOGLE_SECRET=unused \
  -e SERVER_SSL_ENABLED=true -e SERVER_SSL_KEY_STORE=file:/tls/key.p12 \
  -e SERVER_SSL_KEY_STORE_PASSWORD="$password" -e SERVER_SSL_KEY_STORE_TYPE=PKCS12 \
  -e JAVA_TOOL_OPTIONS="-Djavax.net.ssl.trustStore=/tls/trust.p12 -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=$password" \
  "$SUITE_IMAGE" > /dev/null

for _ in {1..60}; do
  curl --cacert "$work/tls.crt" -fsS "$SUITE_URL/actuator/health" > /dev/null 2>&1 && ready=1 && break
  sleep 3
done
if [[ ${ready:-} != 1 ]]; then
  echo "The conformance suite did not start." >&2
  docker ps --all --format '{{.Names}}: {{.Status}}' >&2
  curl --cacert "$work/tls.crt" -sS "$SUITE_URL/actuator/health" >&2 || true
  docker logs ssf-suite 2>&1 | grep -E 'ERROR|Exception|Caused by|Started|denied' | cut -c1-600 | tail -n 40 >&2 || true
  docker logs --tail 40 ssf-suite >&2 || true
  exit 1
fi

export SSL_CERT_FILE="$work/tls.crt"
export Kestrel__Certificates__Default__Path="$work/tls.crt"
export Kestrel__Certificates__Default__KeyPath="$work/tls.key"
export Logging__LogLevel__Default=Warning
dotnet tests/interop/ssf-receiver/bin/Release/net11.0/Sentinel.Interop.SsfReceiver.dll
