#!/usr/bin/env bash

configure_suite_transport() {
  # Never send remote credentials over plaintext or accept an untrusted suite.
  SUITE_CURL_ARGS=(--disable --globoff --connect-timeout 10 --max-time 120)
  if [[ "$FAPI_MODE" == remote ]]; then
    if [[ ! "$SUITE_URL" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9._~/-]*)?$ ]]; then
      echo "::error::Remote FAPI suite requires an HTTPS base URL without credentials, query or fragment" >&2
      return 1
    fi
    SUITE_CURL_ARGS+=(--proto '=https')
  elif [[ "$SUITE_URL" =~ ^https://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?(/|$) ]]; then
    SUITE_CURL_ARGS+=(--proto '=https' --noproxy '*' --cacert infra/fapi-conformance/certs/ca.crt)
    # The generated local CA has no revocation server. Keep certificate and hostname checks.
    if [[ $(curl --disable --version) == *Schannel* ]]; then
      SUITE_CURL_ARGS+=(--ssl-revoke-best-effort)
    fi
  else
    echo "::error::Local FAPI requires an HTTPS loopback URL" >&2
    return 1
  fi
}

suite_curl() {
  curl "${SUITE_CURL_ARGS[@]}" "$@"
}

configure_fapi_scopes() {
  # The scope-order module needs at least two distinct scopes.
  jq -e '
    if (.client | has("scope")) then . else .client.scope = "openid profile" end
    | if (.client2 | has("scope")) then . else .client2.scope = .client.scope end
    | if all(.client.scope, .client2.scope;
        type == "string" and (split(" ") | index("openid") != null and
          index("") == null and (unique | length) >= 2))
      then . else error("Each FAPI client needs openid and another distinct scope") end'
}

prepare_fapi_evidence() {
  mkdir -p -- "$(dirname -- "$1")" && mkdir -- "$1" || {
    echo "::error::FAPI requires a new evidence directory. Set ARTIFACTS_DIR to an unused path." >&2
    return 1
  }
  mkdir -p -- "$1/report" "$1/jwks"
}

fapi_python() {
  local candidate
  for candidate in python3 python; do
    if "$candidate" -c 'import sys; sys.exit(sys.version_info.major != 3)' >/dev/null 2>&1; then
      echo "$candidate"
      return 0
    fi
  done
  echo 'Python 3 required for report verification' >&2
  return 1
}

verify_fapi_report() {
  local interpreter
  interpreter=$(fapi_python) || return 1
  "$interpreter" - "$1" "$2" "$3" <<'PY'
import json, sys, zipfile

with open(sys.argv[2], encoding="utf-8") as results:
    rows = json.load(results)
with zipfile.ZipFile(sys.argv[1]) as archive:
    files = {entry.filename: entry.file_size for entry in archive.infolist()}
    required = {"test-log-{}-{}.json".format(row["module"], row["id"]) for row in rows}
    if not rows or len(required) != len(rows) or len(files) != len(archive.infolist()):
        sys.exit("Empty or ambiguous FAPI report")
    if not all(files.get(name) for name in required | {"index.html"}) or archive.testzip():
        sys.exit("Incomplete or corrupt FAPI report")
    for row in rows:
        name = "test-log-{}-{}.json".format(row["module"], row["id"])
        with archive.open(name) as log:
            info = json.load(log)["testInfo"]
        expected = {"planId": sys.argv[3], "_id": row["id"], "testName": row["module"],
                    "status": row["status"], "result": row.get("result")}
        if any(info.get(key) != value for key, value in expected.items()):
            sys.exit("FAPI log disagrees with the current plan or module results")
PY
}

verify_fapi_evidence() {
  local cert=$1 manifest=$2 sha=$3 digest
  [[ -f "$cert" && ! -L "$cert" && -f "$manifest" && ! -L "$manifest" ]] || return 1
  [[ "$(head -c 5 "$cert")" == '%PDF-' ]] || return 1
  digest=$(sha256sum < "$cert") || return 1
  awk -v sha="$sha" -v digest="${digest%% *}" '
    $1 == "mode:" { modes++; remote += (NF == 2 && $2 == "remote") }
    $1 == "source_sha:" { sources++; matching += (NF == 2 && $2 == sha) }
    $1 == "result:" { results++; passed += (NF == 2 && $2 == "PASSED") }
    $2 == "fapi-certificate.pdf" { certs++; valid += (NF == 2 && $1 == digest) }
    END { exit !(modes == 1 && remote == 1 && sources == 1 && matching == 1 && results == 1 && passed == 1 && certs == 1 && valid == 1) }
  ' "$manifest"
}

classify_fapi_results() {
  jq -r --argjson expected "$1" '
    if type == "array" and $expected > 0 and length == $expected and
       (map(.id) | unique | length) == $expected and
       all(.[]; (.id | type == "string" and test("^\\S+$")) and .status == "FINISHED" and .result == "PASSED")
    then "PASSED" else "FAILED" end' | tr -d "\r"
}

# The suite also accepts unrelated invalid_request failures (e.g. missing DPoP).
verify_mtls_rejection() {
  jq -e '
    .results | map(.src) as $steps |
    ($steps | index("RemoveMTLSCertificates")) as $removed |
    $removed != null and any(.[$removed+1:][];
      .src == "ValidateErrorDescriptionFromTokenEndpointResponseError" and
      .error_description == "Client Certification missing for MTLS HoK Token Binding")
  ' "$1" >/dev/null
}
