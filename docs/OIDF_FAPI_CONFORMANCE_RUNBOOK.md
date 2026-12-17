# OIDF FAPI 2.0 Conformance Gate — Runbook

> **Document ID**: DOC-0017
> **Status**: ACTIVE
> **Governs**: `.github/workflows/fapi-conformance-gate.yml` (remote gate), `security-pipeline.yml` → `fapi-local-preflight` (local pre-flight), `infra/dast/scripts/run-fapi-conformance.sh`, `infra/keycloak/scripts/provision-fapi-conformance-clients.sh`, `infra/keycloak/fapi2-conformance-profile.json`, `infra/fapi-conformance/` (local suite stack), `infra/k8s/staging/` (staging AS manifests), `infra/staging/provision-staging-tls.sh`, `infra/staging/verify-fapi-readiness.sh`
> **Objective**: A verifiable **PASSED** OIDF Conformance result against the FAPI 2.0 Security Profile (DPoP, plain_fapi, private_key_jwt), archived as cryptographically bound release evidence.

This runbook closes the three systemic gaps in the previous conformance setup:

1. **Network topology** — the suite is cloud-hosted and must reach the Authorization Server.
2. **API payload** — the runner now speaks the real suite API (`planName` + `variant` as query parameters, configuration as JSON body, plan id from `id`).
3. **Evidence chain of custody** — the runner downloads the certificate PDF and HTML report export, verifies integrity, and writes a SHA-256 manifest.

---

## 1. Phase 1 — Network Topology (mandatory prerequisite)

The OIDF Conformance Suite initiates outbound HTTP requests to the Authorization Server (Keycloak). A private `keycloak.staging.sentinel.local` address can never be reached by the cloud-hosted suite — any run against it fails with connection errors before a single test executes.

| Requirement | Specification | Verification |
|---|---|---|
| Public URL | `https://keycloak.staging.sentinel.io` (or your domain) | `curl -sI https://<host>/realms/<realm>/.well-known/openid-configuration` → 200 |
| TLS | Public CA (Let's Encrypt / ACM), TLS 1.2 **and** 1.3 | `nuclei -t infra/dast/nuclei/templates/tls-version.yaml` (already gating in DAST) |
| DNS | A/CNAME → staging ingress | `Resolve-DnsName <host>` (PowerShell) |
| Issuer | `https://<host>/realms/<realm>` — must match exactly | Discovery document returns 200 from an external network |
| Proxy headers | Keycloak `proxy-headers` = `xforwarded` so `X-Forwarded-Proto/Host` are honored | DPoP `htu`/`htm` checks pass (see §5 matrix) |
| Resource server | Public Sentinel API base URL for the suite's DPoP resource tests (`RESOURCE_URL`) | `https://api.staging.sentinel.io/` reachable over HTTPS |

> **Deployment note**: TLS 1.3 is already enforced by the DAST gate (`tls-version.yaml`); reuse the same ingress/ingress-nginx TLS configuration for staging Keycloak. Do **not** use the self-signed `infra/certs` bundle — the suite will reject the chain.

### 1.1 Staging manifests (in-repo)

| Artifact | Purpose |
|---|---|
| `infra/k8s/staging/keycloak-staging.yaml` | Namespace + Keycloak deployment (TLS-only, `KC_HTTPS_PROTOCOLS=TLSv1.3`, `KC_PROXY_HEADERS=xforwarded`, DPoP+PAR features, realm import) + Service. Checkov-clean (mirrors the `infra/k8s/keycloak-deployment.yaml` hardening). |
| `infra/k8s/staging/keycloak-staging-ingress.yaml` | ingress-nginx ingress terminating `keycloak.staging.sentinel.io` from the `keycloak-staging-tls` secret; must preserve `Host`/`X-Forwarded-Proto` for DPoP `htu`/`htm` checks. |
| `infra/staging/provision-staging-tls.sh` | Provisions the public-CA certificate into secret `keycloak-staging-tls` — Let's Encrypt via cert-manager (`--issuer cert-manager`, default) or AWS ACM (`--issuer acm`). Idempotent; verifies DNS and certificate validity before exiting 0. Re-run with `STAGING_HOST=api.staging.sentinel.io STAGING_TLS_SECRET=sentinel-api-staging-tls` for the resource server. |
| `infra/k8s/staging/sentinel-api-staging.yaml` | Staging **resource server**: Sentinel API deployment + service (TLS on `:8080` from `sentinel-api-staging-tls`), `redis-staging` revocation store, `init-db` creating `sentinel_dev` on `postgres-staging`, and network policies (ingress-nginx → `:8080`; egress to DNS / postgres / redis / ingress-nginx for the public JWKS). Checkov-clean (mirrors the `infra/k8s/sentinel-api-deployment.yaml` hardening). |
| `infra/k8s/staging/sentinel-api-staging-ingress.yaml` | ingress-nginx ingress terminating `api.staging.sentinel.io` from the `sentinel-api-staging-tls` secret; must preserve `Host`/`X-Forwarded-Proto` for DPoP `htu`/`htm` checks. `RESOURCE_URL=https://api.staging.sentinel.io/` activates the suite's RS tests. |

**Provisioning order** (one-time, runbook phase 1):

```bash
# 1. TLS secret (public CA - REQUIRED; the suite rejects self-signed certs)
bash infra/staging/provision-staging-tls.sh --issuer cert-manager   # or --issuer acm

# 2. Admin credentials secret (values from your secrets vault)
kubectl create secret generic keycloak-staging-admin -n staging \
  --from-literal=KEYCLOAK_ADMIN=<admin> \
  --from-literal=KEYCLOAK_ADMIN_PASSWORD=<password>

# 3. Database credentials secret (username MUST be "keycloak" - the postgres
#    probes hardcode -U keycloak -d keycloak)
kubectl create secret generic keycloak-staging-db -n staging \
  --from-literal=username=keycloak \
  --from-literal=password=<password>

# 4. Realm import config map (ships the FAPI-hardened sentinel-dast realm)
kubectl create configmap sentinel-realm-config -n staging \
  --from-file=infra/keycloak/realms/sentinel-dast.json

# 4b. RS runtime secrets (postgres string must use the keycloak-staging-db
#     credentials with Database=sentinel_dev; keycloak client secret from the
#     sentinel-dast realm's confidential client)
kubectl create secret generic sentinel-api-staging-secrets -n staging \
  --from-literal=postgres-connection-string="Host=postgres-staging;Port=5432;Database=sentinel_dev;Username=keycloak;Password=<password>" \
  --from-literal=keycloak-client-secret=<client-secret>

# 4c. RS TLS secret (public CA for api.staging.sentinel.io)
STAGING_HOST=api.staging.sentinel.io STAGING_TLS_SECRET=sentinel-api-staging-tls \
  bash infra/staging/provision-staging-tls.sh --issuer cert-manager

# 5. Deploy AS + RS + bundled postgres-staging/redis-staging + ingress + network policies
kubectl apply -f infra/k8s/staging/

# 6. DNS: point keycloak.staging.sentinel.io AND api.staging.sentinel.io at the
#    ingress external IP, then re-run provision-staging-tls.sh (steps 4c and
#    the keycloak invocation) to complete the ACME challenges.
```

> **Secret sourcing**: the `kubectl create secret` steps above are the bootstrap
> fallback. Per `docs/KUBERNETES_SECRET_MANAGEMENT_STRATEGY.md`, Sentinel
> clusters must not rely on imperative Secrets — reconcile
> `keycloak-staging-tls`, `keycloak-staging-admin`, and `keycloak-staging-db`
> from a KMS-backed store via External Secrets Operator (Azure Key Vault / AWS
> Secrets Manager + workload identity) before the gate runs. The manifest
> references only secret *names*, so swapping the provisioning mechanism is a
> drop-in change.

## 2. Phase 2 — Keycloak FAPI 2.0 Hardening

### 2.1 Client policy profile

`infra/keycloak/fapi2-conformance-profile.json` is a **Keycloak 26.6.4-verified** client profile. Executor IDs were bytecode-verified against the realm export (`infra/keycloak/realms/sentinel-dast.json`); the IDs in generic third-party guides (`dpop-enforcer`, `par-enforcer`, `secure-signing-algorithm`) do **not** exist in 26.6.4 and are silently ignored on import:

| Intended control | 26.6.4 executor (this profile) | Notes |
|---|---|---|
| PKCE S256 | `pkce-enforcer` | `auto-configure: "true"` required (NPE otherwise) |
| DPoP sender-constraint | `dpop-bind-enforcer` | `auto-configure: "true"` required; **not** `dpop-enforcer` |
| PAR | `secure-par-content` | **not** `par-enforcer` |
| Signing algorithms | `secure-signature-algorithm` | `default-algorithm: PS256`, allow `[PS256, ES256]`; **not** `secure-signing-algorithm` |
| Session | `secure-session` | |
| Request object | *(per-client)* | `request.object.signature.alg=PS256` on the client; no verified policy executor in 26.6.4 |
| mTLS HoK | *(not enforced)* | FAPI 2.0 uses DPoP for sender constraint — `holder-of-key-enforcer` is intentionally omitted (no mTLS ingress; enabling it breaks every token call with `400 Client Certification missing`) |

**Apply** (realm API or admin console → Realm Settings → Client Policies → Create Profile → paste executors; then bind a policy selecting `clientId == sentinel-fapi-conformance*` → profile `fapi2-conformance-profile`). After import, re-verify with the check from `docs/KEYCLOAK_FAPI_ENFORCEMENT.md` (profile count must be > 0 — a `0` proves the wrong-slot mistake returned).

### 2.2 Client registration (automated)

`infra/keycloak/scripts/provision-fapi-conformance-clients.sh` registers **two** confidential clients — the suite tests client-mixup attacks and mandates distinct keys per client:

- `sentinel-fapi-conformance` — primary
- `sentinel-fapi-conformance-mixup` — second client, different key

Both get: `clientAuthenticatorType=client-jwt` (private_key_jwt), `token.endpoint.auth.signing.alg=PS256`, `dpop.bound.access.tokens=true`, `pkce.code.challenge.method=S256`, `require.pushed.authorization.requests=true`, and redirect URIs matching the suite callback:

```
https://www.certification.openid.net/test/a/*/callback
https://www.certification.openid.net/test/a/*/callback?dummy1=lorem&dummy2=ipsum
```

The runner extracts the suite-generated per-plan public JWKS from the plan object and passes it to this hook (`FAPI_PROVISION_HOOK`), which converts the JWK to SPKI PEM and stores it as Keycloak's static `jwt.credential.public.key` client attribute. No keys or secrets are committed; the JWKS lives under `artifacts/fapi/jwks/` (gitignored) per run.

> **Manual fallback** (no admin API access): run `run-fapi-conformance.sh` once without the hook; it archives the suite JWKS to `artifacts/fapi/jwks/`; upload `client-jwks.json` via Keycloak admin console → client → Credentials → *Upload JWKS*; then re-run the runner with `FAPI_PROVISION_HOOK` unset (provisioning skipped, plan continues).

## 3. Phase 3 — Suite API integration (what changed and why)

### 3.1 Pre-flight readiness verification

`infra/staging/verify-fapi-readiness.sh` runs **before** the suite starts (both in the remote gate and manually against staging). It fails fast with triage output instead of burning a certification attempt on a misconfigured AS. Eight checks (plus a ninth, resource-server reachability, when `RESOURCE_URL` is set):

| # | Check | Failure symptom |
|---|---|---|
| 1 | Discovery 200 + `issuer` matches `KEYCLOAK_URL` | Issuer URL mismatch (see §5) |
| 2 | `pushed_authorization_request_endpoint` advertised | PAR feature off — `KC_FEATURES=dpop,par` |
| 3 | Realm keys: PS256 present, RS256 absent | Algorithm confusion (§5) |
| 4 | Client policies bound (count > 0) | Wrong-slot policy import (§2.1) |
| 5 | Client profiles present (count > 0) | Profile never imported |
| 6 | DPoP feature enabled (`/admin/serverinfo`) | Feature flag off |
| 7 | PAR feature enabled (`/admin/serverinfo`) | Feature flag off |
| 8 | TLS 1.3 handshake (`openssl s_client -tls1_3`) | Reverse proxy TLS config |
| 9 | RS reachable over HTTPS (`RESOURCE_URL`) — when set | `api.staging.sentinel.io` DNS/ingress/TLS |

Manual run:

```bash
KEYCLOAK_URL=https://keycloak.staging.sentinel.io/realms/sentinel-dast \
KC_ADMIN_URL=https://keycloak.staging.sentinel.io \
RESOURCE_URL=https://api.staging.sentinel.io/ \
KC_ADMIN_USER=... KC_ADMIN_PASSWORD=... \
bash infra/staging/verify-fapi-readiness.sh
```

The remote gate (`fapi-conformance-gate.yml` → "Verify FAPI Readiness (Pre-flight)") passes the `STAGING_KEYCLOAK_*` secrets; a failing readiness check blocks the run before any suite API call is made.

The previous runner posted the entire payload as the JSON body and attempted to use plan-level start/result endpoints. The current suite API (verified against `openid/conformance-suite`) is:

| Aspect | Previous (broken) | Correct (now implemented) |
|---|---|---|
| Plan creation | `POST /api/plan` JSON body `{planName, server, client}` | `POST /api/plan?planName=...&variant=<json>` + configuration as JSON body |
| Variant matrix | absent | `{"openid":"openid_connect","client_auth_type":"private_key_jwt","sender_constrain":"dpop","fapi_profile":"plain_fapi"}` |
| Plan id | `.planId` | `.id` (fallback `.planId`) |
| Module execution | plan-level `/start` endpoint | `POST /api/runner?test=...&plan=...&variant=...` for each plan module |
| Module result | plan-level `/result` endpoint | `GET /api/info/<runner-id>` until `status=FINISHED` or `INTERRUPTED` |
| HTML report | *(not downloaded)* | `GET /api/plan/exporthtml/<id>` → `fapi-report.zip` (extracted into `report/` only in local mode) |
| Client keys | omitted | ephemeral per-run JWKS generated by the runner; public keys provisioned into Keycloak |

The runner generates two ephemeral client signing JWKS per local run and keeps the private files outside `artifacts/fapi`; only public JWKS are archived and provisioned into Keycloak. To use pre-generated keys instead, set `FAPI_CLIENT_PRIVATE_JWKS` and `FAPI_CLIENT2_PRIVATE_JWKS` in `FAPI_PLAN_CONFIG`, plus `FAPI_CLIENT_JWKS` and `FAPI_CLIENT2_JWKS` for the provisioning hook.

Status values handled: `PASSED`, `FAILED`, `REVIEW`, `ERROR`, `INTERRUPTED`, `COMPLETED` (terminal); module `RUNNING`/`WAITING`/`CREATED` statuses continue polling, up to `FAPI_MAX_POLL`.

## 4. Phase 4 — CI/CD evidence archiving

### 4.1 Local self-hosted suite (pre-flight)

From the repository root use Docker Compose v2, GNU Make, Bash, jq, OpenSSL,
JDK 21, the pinned .NET SDK, Python 3.11+ and Google Chrome. In a virtual
environment install Playwright and cryptography. Use the versions tested by
the local preflight in security-pipeline.yml.

```bash
cp infra/fapi-conformance/.env.example infra/fapi-conformance/.env
# Set FAPI_SUITE_TOKEN and KC_ADMIN_PASSWORD to separate random hex values.
# Generate each with openssl rand -hex 32. Keep .env private.
make fapi-up
```

For an existing .env align KEYCLOAK_ISSUER, KC_ADMIN_URL, KC_REALM and
SENTINEL_API_URL with the example. Keep ports 8444 and 8445 for the driver.
The disposable stack includes Redis, Keycloak, the official suite and the
managed Release build of the sample. The suite calls
`https://sentinel-api:8443/fapi/resource` over TLS. This synthetic GET requires
Development and Fapi__EnableLocalResource=true. It exercises JWT and DPoP
validation. Keycloak UserInfo is checked separately for identity claims.

The hook creates sentinel-fapi from a synthetic DAST user and provisions two
confidential suite clients. A separate confidential resource client named
`sentinel-api` has login and service account flows disabled. The resource
checks token activity online after JWT and DPoP validation to detect
revocation after code reuse. The mapper build generates its credential in
`artifacts/local-check/introspection.secret`. Keep it out of reports. Rotate
it by recreating the disposable realm and resource with a fresh secret.

Only the local resource opts into `DPoP__UseServerNonceTime`. It uses the
short lifetime of a matching server nonce for freshness and atomically
consumes it before dispatch. Without a matching store lookup the normal
client timestamp check applies. JTI replay checks remain enabled.

The local mapper minimizes claims before signing. The
realm permits retries of sender-constrained refresh tokens per
[FAPI 2.0 §5.3.2.1](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1).
The Docker CLI fallback shares Keycloak's network namespace. Use the local
CA truststore and the generated certificate pins. Never use these fixtures
or the driver for hosted tests.

Start the browser first. Use a fresh shared output path for each run.

```bash
# Terminal 1
python tests/scripts/fapi_local_browser.py artifacts/fapi/browser-01 --timeout 600
# Terminal 2
ARTIFACTS_DIR=artifacts/fapi/browser-01 make fapi-conformance-local
```

Each navigation gets a fresh context. The rejection test submits the Keycloak
cancel parameter and does not test theme button visibility. The driver records
visits and uploads only the visible error panel for a single pending evidence
slot. Review screenshots in the suite before teardown. Browser exit status
covers navigation. The runner requires every module to pass. Do not publish
raw logs, credentials or screenshots. `make fapi-down` removes local suite volumes.

Both clients default to `openid profile` for the scope-order test. A custom
plan must include `openid` and at least one other distinct scope. When omitted,
the second client inherits the first client's scope.

The security pipeline runs this preflight on manual dispatch or the run-fapi
PR label. CI retains only the module status summary for 14 days. Hosted
verification is separate.

#### Local verification on 2026-12-15

The Keycloak 26.6.4 and Sentinel resource run finished all 53 runners.
Happy flow, user rejection and identity claims passed. The runner exited 1
with 47 PASSED, 5 REVIEW, 0 WARNING and 1 SKIPPED (plan `HpfK4ytIQbflH`).
All four former warnings passed, including code reuse and DPoP clock skew.
The other two now receive HTTP 400 for unsupported response types. This
depends on the local `CodeOnlyPar` Keycloak extension, which validates
form grants after client authentication. It uses the internal OIDC extension
SPI. Retest it on every Keycloak upgrade. These results apply only to the
customized fixture and do not establish hosted conformance.

The local workflow preserves the runner exit code and verifies the exported
archive against the current plan for both variants. The DPoP evidence step
runs even when the plan fails. Its job summary lists the error categories
and screenshot hashes, plus the certificate-specific skip reason. A successful
evidence check does not grant conformance. The six modules must be present.
Any additional review, unexplained skip, missing evidence or mismatched
request fails verification. Use the local instructions above to inspect raw
screenshots and request logs before teardown. Keep those files private.

The suite requires review of the five browser captures. Check the captures
in the exported plan alongside the corresponding request logs.

| Scenario | Observed Keycloak page | Assessment |
|---|---|---|
| State outside the request object | Include state in the pushed authorization request | The error explicitly identifies state. |
| Unsigned request without PAR | Missing request_uri | Consistent with rejection. |
| Reuse after completion | PAR not found or already used | Consistent with rejection. |
| Expired request URI | PAR not found or already used | The trace confirms a 60-second wait before rejection. |
| Different client | Invalid Request | The trace confirms the switch to sentinel-fapi-conformance-mixup before rejection. |

Keycloak 26.6.4 consumes the PAR record in `AuthzEndpointParParser` on
initial lookup. The pending retry passed. The local PendingPar extension
resumes the unauthenticated tab for the identical query and client in the
same browser session for up to 30 seconds. It never restores the PAR record.
ParPolicy clarifies the error for state supplied outside PAR. Retest both
internal SPI overrides on each Keycloak upgrade.

The private_key_jwt + DPoP variant skips the non-alias holder-of-key test
even when discovery publishes a separate alias. Preserve the original
result. To run this module and the mTLS happy flow separately, follow the same local steps
with `FAPI_LOCAL_MTLS_PROBE=true` exported in both the browser and runner
shells, using a new shared artifact directory. Unset it for the full plan.
The probe provisions a separate `sentinel-fapi-mtls` realm with certificate
binding. It requires the exported trace to show certificate removal and
Keycloak's specific missing-certificate response. A generic OAuth rejection
or missing DPoP proof fails this check.

Run `python tests/scripts/verify_fapi_mtls.py -v` after provisioning the
default realm. The Docker alias `https://mtls-token:8446` listens on host
loopback port 8446 and accepts only token POSTs with a local CA-issued
client certificate. The gateway terminates mTLS and verifies upstream TLS.
It overwrites the forwarded certificate header with the verified client leaf.
Keycloak accepts this header only from the pinned proxy TLS peer on the
local token paths. Regenerate fixture credentials together and recreate the
containers when rotating the proxy certificate. The happy flow uses Keycloak
UserInfo and two distinct client certificates. After the suite passes,
the runner checks each exported access token's cnf.x5t#S256 against the
SHA-256 digest of its client's DER certificate. Keep exports private.

For each recognized error page the browser records a static observation
and SHA-256 of the submitted PNG in `review-<runner-id>.json`. After export,
run `python tests/scripts/verify_fapi_reviews.py "$ARTIFACTS_DIR"`.
All five hashes and request checks matched in the run above. Both separate
mTLS modules passed (plan `u0oDjy2Z4CtOD`). Neither check changes the full
plan verdict. OIDF review is still required.

The local mapper omits session identifiers from ID tokens and UserInfo for
these synthetic clients. The access token retains its session binding.
This setup does not exercise relying-party logout. Recreate the disposable
Keycloak container after mapper or realm changes to reload the fixture.

### 4.2 Remote (authoritative) gate

Use a new `ARTIFACTS_DIR` for each remote run. The runner refuses to reuse a directory.
After all modules pass, it checks the downloaded PDF header and verifies the ZIP integrity,
index and each JSON log against the current plan ID, module ID, name, status and result.
Missing or inconsistent evidence fails the run. Only manifests marked `mode: remote` qualify.
These checks do not authenticate the certificate issuer.

`.github/workflows/fapi-conformance-gate.yml` runs on `release/**` + on demand against GitHub environment `staging-fapi`. Pipeline:

1. **Verify FAPI Readiness (Pre-flight)** — `infra/staging/verify-fapi-readiness.sh` (§3.1); a failed check fails the run before the suite is invoked.
2. **Run FAPI 2.0 Conformance Suite** — any non-`PASSED` outcome exits non-zero → the workflow (and therefore the `release/**` push) is blocked.
3. **Commit Evidence on PASSED** — archives `fapi2-certificate-<YYYY-MM-DD>.pdf` + `fapi-evidence-manifest.txt` into `docs/compliance/` and pushes to the release branch (skipped if today's certificate is already committed — a repeat run terminates after one extra execution and cannot loop).
4. **FAPI 2.0 Evidence Gate (release proof)** — defense-in-depth: re-checks out the release branch and verifies the certificate + manifest are committed before the run is green.

CI archives the result JSON, certificate and manifest for up to 90 days under the commit SHA. Retrieve full traces from the access-controlled suite and store them in the restricted evidence archive. Configure these secrets:

| Secret | Purpose |
|---|---|
| `FAPI_SUITE_URL` | Suite base URL (hosted or self-hosted) |
| `FAPI_SUITE_TOKEN` | Suite API token (OIDF account required for hosted certification runs) |
| `STAGING_KEYCLOAK_ISSUER` | Public issuer, e.g. `https://keycloak.staging.sentinel.io/realms/sentinel-dast` |
| `STAGING_API_RESOURCE_URL` | Public Sentinel API base URL for DPoP resource tests |
| `STAGING_KEYCLOAK_ADMIN_URL` / `_USER` / `_PASSWORD` | Keycloak admin API for the provisioning hook |
| `STAGING_KEYCLOAK_REALM` | Realm to provision (e.g. `sentinel-dast`) |

## 5. Phase 5 — First-run failure matrix (triage playbook)

The suite will fail on the first run — that is expected and is the point. Triage the failures from `artifacts/fapi/fapi-result.json` (failing modules are printed to CI logs) and `artifacts/fapi/report/`:

| OIDF failure area | Root cause (Keycloak/Sentinel) | Remediation |
|---|---|---|
| `iss` parameter missing in AuthZ response | RFC 9207 issuer parameter disabled | Keycloak Realm Settings → Security Defenses → enable *Authorization Response Issuer Parameter* (realm attribute `authorizationResponseIssuerParameter: true`) |
| DPoP `htu`/`htm` mismatch | Reverse proxy strips/rewrites `X-Forwarded-Proto`/`Host` | Keycloak `proxy-headers: xforwarded`; never terminate TLS on a path that alters `Host` |
| `nonce` not bound to DPoP proof | Nonce rotation rejects suite timing | Keep nonce rotation enabled but verify rotation TTL exceeds the suite's request window (Keycloak default is compatible) |
| PAR `request_uri` replay | `request_uri` accepted more than once | `secure-par-content` active (profile above); PAR URIs are single-use with ≤ 60 s TTL by the executor |
| Algorithm confusion (RS256) | JWKS exposes RS256 alongside PS256 | Realm signing keys must be PS256 primary (as `sentinel-dast.json` ships); do not add RS256 providers |
| Error response format | HTML or non-RFC6749 errors on 400/401 | Sentinel's global exception handler returns RFC 6749/RFC 7807 JSON for OAuth endpoints (already covered by `Sentinel.Contracts`) |
| private_key_jwt rejected | Client JWKS not yet trusted | Provisioning order: plan → extract JWKS → provision hook → start. Rerun with the hook or manual upload (§2.2) |
| Client mixup tests fail | Second client missing or same key | Both `sentinel-fapi-conformance` and `...-mixup` registered with **different** per-plan keys |
| Discovery failure | Issuer URL mismatch | `ISSUER_URL` must equal the exact `issuer` of the realm (no trailing slash) and be publicly resolvable |

## 6. Executive sign-off criteria

The gate now automates step 2 below (certificate + manifest committed to `docs/compliance/` on PASSED). Remaining manual steps:

1. Download the artifact pack `fapi2-conformance-evidence-<sha>`; verify the certificate against the manifest and tested SHA with `verify_fapi_evidence` from `infra/dast/scripts/fapi-policy.sh`. The manifest also covers restricted files excluded from the download.
2. *(automated)* Certificate committed to `docs/compliance/fapi2-certificate-<YYYY-MM-DD>.pdf` plus the manifest (`fapi-evidence-manifest.txt`) as the attestation of provenance — confirm the "Commit Evidence on PASSED" step ran and the "FAPI 2.0 Evidence Gate" job is green.
3. Link the certificate and manifest from `docs/09-COMPLIANCE-AND-TRACEABILITY.md` (evidence index) — the OIDF suite plan page `plan-detail.html?plan=<id>` (recorded in the manifest) is the third-party verifiable source.
4. Once OIDF formally lists Sentinel on https://openid.net/developers/certification/ add the conformance badge to the root `README.md`.

> **Certification note**: results from a self-hosted suite instance are for internal evidence only; a formal OIDF certificate requires the hosted suite (certification.openid.net) and the Foundation's certification fee/process. Design the gate to target the hosted URL with the repo-owned token; local instances are for pre-flight.

## 7. Local pre-flight checklist

```bash
# 1. syntax gates
bash -n infra/dast/scripts/run-fapi-conformance.sh
bash -n infra/keycloak/scripts/provision-fapi-conformance-clients.sh
bash -n infra/fapi-conformance/certs/generate-fapi-certs.sh
bash -n infra/staging/provision-staging-tls.sh
bash -n infra/staging/verify-fapi-readiness.sh
# 2. compose validation
docker compose -f infra/fapi-conformance/docker-compose.yml --env-file infra/fapi-conformance/.env.example config --quiet
# 3. dry payload check (no network): validate the config builder
jq -n --arg i "https://keycloak:8443/realms/sentinel-dast/.well-known/openid-configuration" \
      '{server:{discoveryUrl:$i}, client:{client_id:"sentinel-fapi-conformance"}, client2:{client_id:"sentinel-fapi-conformance-mixup"}}'
# 4. profile import sanity (see docs/KEYCLOAK_FAPI_ENFORCEMENT.md re-import check)
# 5. staging readiness (against the deployed AS, §3.1)
KEYCLOAK_URL=https://keycloak.staging.sentinel.io/realms/sentinel-dast \
  KC_ADMIN_URL=https://keycloak.staging.sentinel.io \
  KC_ADMIN_USER=... KC_ADMIN_PASSWORD=... \
  bash infra/staging/verify-fapi-readiness.sh
# 6. local pre-flight: make fapi-up && make fapi-conformance-local
# 7. hosted certification run: FAPI_MODE=remote make fapi-conformance
```
