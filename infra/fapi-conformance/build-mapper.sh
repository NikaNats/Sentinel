#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1
version=26.6.4
out=artifacts/local-check
mkdir -p "$out"
tmp=$(mktemp -d "$out/mapper.XXXXXXXX")
cid=$(docker create "quay.io/keycloak/keycloak:$version")
trap 'docker rm "$cid" >/dev/null; rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/classes/META-INF/services"
for lib in services core server-spi server-spi-private common; do
  docker cp "$cid:/opt/keycloak/lib/lib/main/org.keycloak.keycloak-$lib-$version.jar" "$tmp/"
done
docker cp "$cid:/opt/keycloak/lib/lib/main/com.fasterxml.jackson.core.jackson-annotations-2.21.jar" "$tmp/"
javac --release 21 -proc:none -classpath "$tmp/*" -d "$tmp/classes" infra/fapi-conformance/mapper/MinimalIdToken.java
echo io.sentinel.fapi.MinimalIdToken > "$tmp/classes/META-INF/services/org.keycloak.protocol.ProtocolMapper"
jar --create --file "$out/mapper.jar" -C "$tmp/classes" .
