#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export KEYCLOAK_URL=https://identity.example/realms/test KC_ADMIN_URL=https://identity.example
export RESOURCE_URL=https://api.example/resource REALM=test KC_ADMIN_TOKEN=fixture
export STAGING_KEYCLOAK_ISSUER="$KEYCLOAK_URL" STAGING_KEYCLOAK_ADMIN_URL="$KC_ADMIN_URL"
export STAGING_API_RESOURCE_URL="$RESOURCE_URL" STAGING_KEYCLOAK_REALM=test
export STAGING_KEYCLOAK_ADMIN_USER=test STAGING_KEYCLOAK_ADMIN_PASSWORD=fixture
export FAPI_SUITE_URL=https://suite.example FAPI_SUITE_TOKEN=fixture
python=python3
python3 --version >/dev/null 2>&1 || python=python
settings=infra/staging/check-hosted-settings.py
"$python" "$settings"
if output=$(FAPI_SUITE_TOKEN=' ' STAGING_KEYCLOAK_REALM=other \
    STAGING_KEYCLOAK_ADMIN_URL=http://private.example "$python" "$settings" 2>&1); then exit 1; fi
[[ "$output" == *FAPI_SUITE_TOKEN* && "$output" == *STAGING_KEYCLOAK_ISSUER* &&
   "$output" == *STAGING_KEYCLOAK_ADMIN_URL* && "$output" != *private.example* ]]

openssl() { [[ "$*" == *"-connect identity.example:443 -servername identity.example -verify_hostname identity.example"* ]]; }
curl() {
    case "$*" in
        *openid-configuration*)
            case "$scenario" in
                empty) return 0 ;;
                malformed) echo 'invalid'; return 0 ;;
                transport) return 22 ;;
                mismatch) echo '{"issuer":"other"}'; return 0 ;;
            esac
            echo '{"issuer":"https://identity.example/realms/test","pushed_authorization_request_endpoint":"https://identity.example/par"}' ;;
        */certs) echo '{"keys":[{"alg":"PS256"}]}' ;;
        */policies) echo '{"policies":[{"enabled":true}]}' ;;
        */profiles) echo '{"profiles":[{}]}' ;;
        */serverinfo)
            enabled=true
            if [[ "$scenario" == disabled ]]; then enabled=false; fi
            printf '{"features":[{"name":"DPOP","enabled":%s},{"name":"PAR","enabled":true}]}' "$enabled" ;;
        */resource) if [[ "$scenario" == outage ]]; then echo 503; else echo 401; fi ;;
        *) return 1 ;;
    esac
}
export -f curl openssl
export VERIFY_TLS=true scenario
for scenario in valid empty malformed transport mismatch disabled outage; do
    if output=$(bash infra/staging/verify-fapi-readiness.sh); then
        [[ "$scenario" == valid && "$output" == *"9 passed, 0 failed"* ]] || exit 1
    else
        [[ "$scenario" != valid && "$output" == *"[FAIL]"* ]] || { echo "$output"; exit 1; }
    fi
done
echo "Hosted settings and FAPI readiness checks passed"
