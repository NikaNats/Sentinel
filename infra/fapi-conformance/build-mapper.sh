#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1
version=26.6.4
out=artifacts/local-check
mkdir -p "$out"
# Independent confidential client for online token checks on the synthetic resource.
if [[ ! -s "$out/introspection.secret" ]]; then
  (umask 077; openssl rand -hex 32 > "$out/introspection.secret")
fi
tmp=$(mktemp -d "$out/mapper.XXXXXXXX")
cid=$(docker create "quay.io/keycloak/keycloak:$version")
trap 'docker rm "$cid" >/dev/null; rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/classes/META-INF/services"
for lib in services core server-spi server-spi-private common; do
  docker cp "$cid:/opt/keycloak/lib/lib/main/org.keycloak.keycloak-$lib-$version.jar" "$tmp/"
done
docker cp "$cid:/opt/keycloak/lib/lib/main/com.fasterxml.jackson.core.jackson-annotations-2.21.jar" "$tmp/"
docker cp "$cid:/opt/keycloak/lib/lib/main/jakarta.ws.rs.jakarta.ws.rs-api-3.1.0.jar" "$tmp/"
javac --release 21 -proc:none -classpath "$tmp/*" -d "$tmp/classes" infra/fapi-conformance/mapper/*.java
echo io.sentinel.fapi.CodeOnlyPar > "$tmp/classes/META-INF/services/org.keycloak.protocol.oidc.ext.OIDCExtProviderFactory"
echo io.sentinel.fapi.MinimalIdToken > "$tmp/classes/META-INF/services/org.keycloak.protocol.ProtocolMapper"
echo io.sentinel.fapi.MtlsDiscovery > "$tmp/classes/META-INF/services/org.keycloak.wellknown.WellKnownProviderFactory"
echo io.sentinel.fapi.ProxyCertificate > "$tmp/classes/META-INF/services/org.keycloak.services.x509.X509ClientCertificateLookupFactory"
echo io.sentinel.fapi.ParPolicy > "$tmp/classes/META-INF/services/org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory"
echo io.sentinel.fapi.PendingPar > "$tmp/classes/META-INF/services/org.keycloak.protocol.LoginProtocolFactory"
mkdir -p "$out/providers"
jar --create --file "$out/providers/mapper.jar" -C "$tmp/classes" .
