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

verify_fapi_evidence() {
  local cert=$1 manifest=$2 sha=$3 digest
  [[ -f "$cert" && ! -L "$cert" && -f "$manifest" && ! -L "$manifest" ]] || return 1
  [[ "$(head -c 5 "$cert")" == '%PDF-' ]] || return 1
  digest=$(sha256sum < "$cert") || return 1
  awk -v sha="$sha" -v digest="${digest%% *}" '
    $1 == "source_sha:" { sources++; matching += ($2 == sha) }
    $1 == "result:" { results++; passed += ($2 == "PASSED") }
    $2 == "fapi-certificate.pdf" { certs++; valid += ($1 == digest) }
    END { exit !(sources == 1 && matching == 1 && results == 1 && passed == 1 && certs == 1 && valid == 1) }
  ' "$manifest"
}

classify_fapi_results() {
  jq -r --argjson expected "$1" '
    if $expected > 0 and length == $expected and
       (map(.id) | unique | length) == $expected and
       all(.[]; (.id | type == "string" and length > 0) and .status == "FINISHED" and .result == "PASSED")
    then "PASSED" else "FAILED" end' | tr -d "\r"
}
