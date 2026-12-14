#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../infra/dast/scripts/fapi-policy.sh"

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
trap 'rm -f "$tmp/cert" "$tmp/manifest" "$tmp/results" "$tmp/archive"; rmdir "$tmp/run/report" "$tmp/run/jwks" "$tmp/run" "$tmp"' EXIT
FAPI_MODE=remote
prepare_fapi_evidence "$tmp/run"
if prepare_fapi_evidence "$tmp/run" 2>/dev/null; then exit 1; fi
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
