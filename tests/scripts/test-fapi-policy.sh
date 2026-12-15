#!/usr/bin/env bash
set -euo pipefail
bash "$(dirname "$0")/test-fapi-readiness.sh"
source "$(dirname "${BASH_SOURCE[0]}")/../../infra/dast/scripts/fapi-policy.sh"

probe_log='{"results":[{"src":"RemoveMTLSCertificates"},{"src":"ValidateErrorDescriptionFromTokenEndpointResponseError","error_description":"Client Certification missing for MTLS HoK Token Binding"}]}'
verify_mtls_rejection - <<< "$probe_log"
if verify_mtls_rejection - <<< "${probe_log/Client Certification missing for MTLS HoK Token Binding/DPoP proof is missing}" ||
   verify_mtls_rejection - <<< "${probe_log/RemoveMTLSCertificates/OtherStep}"; then
  echo 'Accepted insufficient mTLS evidence' >&2
  exit 1
fi

configure_fapi_scopes <<< '{"client":{},"client2":{}}' |
  jq -e '.client.scope == "openid profile" and .client2.scope == .client.scope' >/dev/null
configure_fapi_scopes <<< '{"client":{"scope":"openid email"},"client2":{"scope":"profile openid"}}' |
  jq -e '.client.scope == "openid email" and .client2.scope == "profile openid"' >/dev/null
for scope in 'null' '""' '"openid"' '"openid openid"' '"profile email"'; do
  if configure_fapi_scopes <<< "{\"client\":{},\"client2\":{\"scope\":$scope}}" >/dev/null 2>&1; then
    echo "Unexpectedly accepted client2 scope $scope" >&2
    exit 1
  fi
done

# Capture the actual curl arguments without network access.
curl() { printf '%s\n' "$@"; }
FAPI_MODE=remote
for SUITE_URL in http://suite.test https://user@suite.test 'https://suite.test/?secret' file:///tmp; do
  if configure_suite_transport 2>/dev/null; then exit 1; fi
done
SUITE_URL=https://suite.test:443/api
configure_suite_transport
args=$(suite_curl "$SUITE_URL")
[[ $args == --disable* && $args == *'=https'* && $args != *--insecure* ]]
FAPI_MODE=local
SUITE_URL=https://localhost:8444
configure_suite_transport
args=$(suite_curl "$SUITE_URL")
[[ $args == *--cacert* && $args == *infra/fapi-conformance/certs/ca.crt* && $args != *--insecure* ]]
SUITE_URL=https://localhost.example.test
if configure_suite_transport 2>/dev/null; then exit 1; fi

ok='{"id":"a","status":"FINISHED","result":"PASSED"}'
[[ $(classify_fapi_results 1 <<< "[$ok]") == PASSED ]]
[[ $(classify_fapi_results 0 <<< '[]') == FAILED ]]
[[ $(classify_fapi_results 2 <<< "[$ok]") == FAILED ]]
for other in "$ok" '{"status":"FINISHED","result":"PASSED"}' \
  '{"id":" ","status":"FINISHED","result":"PASSED"}' \
  '{"id":"b","status":"FINISHED","result":null}' \
  '{"id":"b","status":"INTERRUPTED","result":"PASSED"}' \
  '{"id":"b","status":"RUNNING","result":"PASSED"}' \
  '{"id":"b","status":"FINISHED","result":"REVIEW"}'; do
  [[ $(classify_fapi_results 2 <<< "[$ok,$other]") == FAILED ]]
done
echo 'FAPI transport and result checks passed'

tmp=$(mktemp -d)
trap 'rm -f "$tmp/cert" "$tmp/manifest" "$tmp/results" "$tmp/archive" "$tmp/kcadm" "$tmp/public.json" "$tmp/clients"; rmdir "$tmp/run/report" "$tmp/run/jwks" "$tmp/run" "$tmp"' EXIT
FAPI_MODE=remote
prepare_fapi_evidence "$tmp/run"
if prepare_fapi_evidence "$tmp/run" 2>/dev/null; then exit 1; fi
if FAPI_MODE=local prepare_fapi_evidence "$tmp/run" 2>/dev/null; then exit 1; fi
PYTHON_CMD=$(fapi_python)
"$PYTHON_CMD" - "$tmp/archive" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as report:
    report.writestr("index.html", "<html></html>")
    report.writestr("test-log-discovery-a.json",
                    '{"testInfo":{"planId":"p","_id":"a","testName":"discovery","status":"FINISHED","result":"PASSED"}}')
PY
printf '[{"id":"a","module":"discovery","status":"FINISHED","result":"PASSED"}]' > "$tmp/results"
verify_fapi_report "$tmp/archive" "$tmp/results" p
if verify_fapi_report "$tmp/archive" "$tmp/results" stale 2>/dev/null; then exit 1; fi
printf '[{"id":"a","module":"discovery","status":"FINISHED","result":"FAILED"}]' > "$tmp/results"
if verify_fapi_report "$tmp/archive" "$tmp/results" p 2>/dev/null; then exit 1; fi
printf '[{"id":"b","module":"discovery"}]' > "$tmp/results"
if verify_fapi_report "$tmp/archive" "$tmp/results" p 2>/dev/null; then exit 1; fi
printf 'invalid' > "$tmp/archive"
if verify_fapi_report "$tmp/archive" "$tmp/results" p 2>/dev/null; then exit 1; fi
printf '%%PDF-test' > "$tmp/cert"
digest=$(sha256sum < "$tmp/cert")
printf 'source_sha: abc\nresult: PASSED\n%s    fapi-certificate.pdf\n' "${digest%% *}" > "$tmp/manifest"
if verify_fapi_evidence "$tmp/cert" "$tmp/manifest" abc; then exit 1; fi
echo 'mode: remote' >> "$tmp/manifest"
verify_fapi_evidence "$tmp/cert" "$tmp/manifest" abc
if verify_fapi_evidence "$tmp/cert" "$tmp/manifest" def; then exit 1; fi
printf 'changed' >> "$tmp/cert"
if verify_fapi_evidence "$tmp/cert" "$tmp/manifest" abc; then exit 1; fi
printf '%%PDF-test' > "$tmp/cert"
echo 'mode: local' >> "$tmp/manifest"
if verify_fapi_evidence "$tmp/cert" "$tmp/manifest" abc; then exit 1; fi
echo 'FAPI evidence checks passed'

# Capture only client bodies. No admin connection is made.
cat > "$tmp/kcadm" <<'SH'
#!/usr/bin/env bash
case "$1" in
  config) exit 0 ;;
  get) echo '[]' ;;
  create)
    while [[ $# -gt 0 && $1 != -b ]]; do shift; done
    printf '%s\n' "${2:?Missing client body}" >> "$CLIENT_CAPTURE" ;;
  *) exit 1 ;;
esac
SH
chmod +x "$tmp/kcadm"
"$PYTHON_CMD" - > "$tmp/public.json" <<'PY'
import base64, json
from cryptography.hazmat.primitives.asymmetric import rsa
n = rsa.generate_private_key(65537, 2048).public_key().public_numbers().n
print(json.dumps({"keys":[{"kty":"RSA","e":"AQAB","kid":"custom-id",
    "n":base64.urlsafe_b64encode(n.to_bytes(256, "big")).decode().rstrip("=")}]}))
PY
CLIENT_CAPTURE="$tmp/clients" KCADM_BIN="$tmp/kcadm" KC_ADMIN_TOKEN=fixture \
  KC_ADMIN_URL=https://keycloak.test FAPI_SUITE_URL=https://suite.test:9444/ \
  FAPI_CLIENT_JWKS="$tmp/public.json" FAPI_CLIENT2_JWKS="$tmp/public.json" \
  bash "$(dirname "${BASH_SOURCE[0]}")/../../infra/keycloak/scripts/provision-fapi-conformance-clients.sh" >/dev/null
jq -se 'length == 2 and all(.[]; .redirectUris == ["https://suite.test:9444/test/*"]
  and .attributes["jwt.credential.kid"] == "custom-id"
  and .attributes["require.pushed.authorization.requests"] == "true")' "$tmp/clients" >/dev/null
echo 'FAPI client provisioning checks passed'
