# Keycloak FAPI 2.0 Enforcement (26.6.4)

> **Document ID**: DOC-0016
> **Last Updated**: 2026-08-16
> **Applies To**: `infra/keycloak/realms/sentinel.json`, `infra/keycloak/realms/sentinel-dast.json`, `src/Sentinel.Keycloak`
> **Status**: Repository documentation records prior live-enforcement evidence from `Sentinel.Contracts` Keycloak (41/41), live probes, and the browser-mediated FAPI 2.0 E2E suite (8/8, `Sentinel.Tests.Integration.Federation`); this review did not independently rerun those suites or probes.

## Context

The realm files previously declared FAPI client policies under the wrong schema
slot. Keycloak 26.6.4 splits policy and profile representations across TWO
separate top-level realm keys:

| Key | Holds | Example |
|---|---|---|
| `clientPolicies` | `policies` + `globalPolicies` only | rule: which clients / conditions |
| `clientProfiles` | `profiles` + `globalProfiles` only | which executors run |

Any `clientProfiles`/`profiles` nested inside `clientPolicies` is silently
ignored at import (`ClientPoliciesRepresentation` deserializes only
`policies`/`globalPolicies`), which dropped **all** enforcement while the realm
reported healthy. The imported realm authenticated with zero client policies
active.

## 26.6.4 executor IDs (bytecode-verified)

| Intended | 26.6.4 executor ID | Notes |
|---|---|---|
| PKCE | `pkce-enforcer` | requires `auto-configure: "true"` (NPE otherwise) |
| DPoP | `dpop-bind-enforcer` | NOT `dpop-enforcer`; `auto-configure: "true"` required |
| Signature | `secure-signature-algorithm` | NOT `secure-signing-algorithm`; config `default-algorithm` + `algorithm` |
| Session | `secure-session` | – |
| HoK (mTLS) | `holder-of-key-enforcer` | NOT deployed, see Gaps |
| PAR | `secure-par-content` | Configured in `sentinel-dast` (`sentinel-dast.json:231`); main realm config includes `require.pushed.authorization.requests: true` on `sentinel-api-client` (`sentinel.json:260`); live enforcement not independently rerun here |
| Implicit | `reject-implicit-grant` | `auto-configure: "true"` required |
| ROPC | `reject-ropc-grant` | `auto-configure: "true"` required |

## Live enforcement (prior repository evidence; not rerun in this review)

- **DPoP universal**: every token-endpoint call without an RFC 9449 proof →
  `400 DPoP proof is missing`. Access tokens carry `typ: DPoP`, and
  `token_type: "DPoP"` in token responses.
- **Signing**: the repository records a PS256 default/single algorithm and no RS256 signing key in the inspected Keycloak state because `components` shipped a PS256 primary + RSA-OAEP encryption key provider; prior admin `/admin/realms/sentinel/keys` and JWKS introspection are repository evidence, not a fresh live check.
- **PKCE**: S256 auto-configured on all clients.
- **Audiences**: `sentinel-api-client` and `sentinel-m2m-worker` token
  audiences via `oidc-audience-mapper`; correct 26.6.4 config keys are
  `included.custom.audience` + `access.token.claim` (the older
  `includedClientAudience` key is a dead Java-field name).
- **Authz-code flow**: interactive login now sends `client_data` and observes
  the `KC_RESTART` cookie (Keycloak 26 login form behavior).
- **eventsListeners**: `["jboss-logging"]` only — the phantom `event-queue`
  listener emitted `KC-SERVICES0083` errors on every event.

## WebAuthn AAL3 (NIST 800-63B) — realm configuration

Added 2026-08-15; the repository records prior verification against a Keycloak **26.6.4** container (`--import-realm`, admin API introspection). This review did not independently rerun that container verification. Both realm files carry the same
configuration; the DAST realm keeps `rpId localhost` and no client binding.

### WebAuthn policy (realm `attributes`)

| Attribute | Value | Rationale |
|---|---|---|
| `webAuthnPolicyRpEntityName` | `Sentinel Government` / `Sentinel DAST` | RP display name |
| `webAuthnPolicyRpId` | `sentinel.local` / `localhost` | per-realm origin anchor |
| `webAuthnPolicySignatureAlgorithms` | `"ES256,RS256"` | **comma-separated string** — arrays fail import (`Cannot deserialize value of type java.lang.String from Array value`) |
| `webAuthnPolicyAttestationConveyancePreference` | `direct` | MDS3-validatable attestation (FR-10) |
| `webAuthnPolicyAuthenticatorAttachment` | `cross-platform` | AAL3-appropriate |
| `webAuthnPolicyRequireResidentKey` | `required` | valid values are `required/preferred/discouraged` (`"Yes"` from an earlier plan is invalid) |
| `webAuthnPolicyUserVerificationRequirement` | `required` | FR-09 |
| `webAuthnPolicyCreateTimeout` | `300` | seconds |
| `webAuthnPolicyAvoidSameAuthenticatorRegister` | `false` | |
| `webAuthnPolicyAcceptableAaguids` / `webAuthnPolicyExtraOrigins` | `""` | empty string, not array (same deserialization rule) |
| `acr.loa.map` | `{"government-aal3-browser":"acr3"}` | FR-11: `acr3` after this flow |
| brute force (realm level) | `bruteForceProtected: true`, `failureFactor: 5`, `maxDeltaTimeSeconds: 600` | FR-14 (already present) |

### Flow tree (`government-aal3-browser`)

```
government-aal3-browser
├─ [ALTERNATIVE] Cookie
├─ [ALTERNATIVE] Identity Provider Redirector
└─ [ALTERNATIVE] gov-aal3-forms
   ├─ [REQUIRED] Username Password Form
   ├─ [REQUIRED] WebAuthn Authenticator          (UV=required enforced by policy)
   └─ [CONDITIONAL] gov-aal3-otp-recovery
      ├─ [REQUIRED] Condition - user configured   (config: alias=CONFIGURE_TOTP)
      └─ [REQUIRED] OTP Form
```

- `webauthn-register` required action: enabled, **default action** (priority 10)
  → FR-13 (credential enrollment on first login).
- FR-12 (TOTP *only* as recovery after repeated WebAuthn failure) cannot be
  expressed natively: Keycloak has no "N failures → TOTP" condition. The
  implemented form is `Condition - user configured` + OTP Form — TOTP is
  offered to users who configured it. A failure-count trigger requires a
  custom authenticator SPI (documented limitation, not blocking).

### Client binding — not importable, applied via admin API

Single-file realm import on 26.6.4 fails when a client carries
`authenticationFlowBindingOverrides.browser` referencing a *custom* flow:

```
ERROR: Unable to resolve auth flow binding override for: browser
```

The flow imports fine; only the client→flow binding fails. Apply it after
import with the idempotent helper (same kcadm conventions as the FAPI
provisioner):

```bash
KC_ADMIN_URL=https://keycloak:8443 \
KC_REALM=sentinel \
KC_ADMIN_USER=admin KC_ADMIN_PASSWORD=... \
DOCKER_FALLBACK=true infra/keycloak/scripts/apply-browser-flow-bindings.sh
```

Default binding: `sentinel-api-client` → `government-aal3-browser`
(override via `BINDINGS="clientId=flowAlias ..."`).

### kcadm-in-docker fallback notes (Windows/Git Bash)

Each `kcadm` call is a separate `--rm` container, so the session must survive
across invocations — and the image's `user.home` is the **passwd home of the
uid** (`keycloak` user → `/opt/keycloak`, root → `/root`). The fallback uses
`-u root -v kcadm-credentials:/root/.keycloak` + `--entrypoint
/opt/keycloak/bin/kcadm.sh` (the `kc.sh` entrypoint has no kcadm dispatch).
`MSYS_NO_PATHCONV=1` prevents Git Bash from converting `/opt/...` to a Windows
path, and `python3` is detected with a `python` fallback (Windows Store alias).

## Runtime DPoP client support

The Sentinel runtime ensures every outbound token-endpoint call carries a DPoP proof:

- `KeycloakDpopProofFactory` (`src/Sentinel.Keycloak/Dpop/`): single per-process
  RSA key, PS256 (FAPI baseline) RFC 9449 proofs, unique `jti`/`iat` per call,
  optional `ath` claim is supported by the factory, but the current
  `DpopProofDelegatingHandler` uses the two-argument proof path, so generated
  refresh proofs omit `ath`; live end-to-end refresh binding is not established.
- `DpopProofDelegatingHandler`: attached to the `keycloak-admin`,
  `KeycloakUmaPermissionService`, `KeycloakTokenRefreshService`, and
  `KeycloakTokenExchangeService` HTTP clients. Caller-supplied `DPoP` headers
  (e.g. a browser-held key forwarded for refresh) are preserved, never
  overwritten.

Prior repository evidence reports Keycloak 26.6.4 client_credentials with a PS256 proof returned 200 with `token_type=DPoP`, while a no-proof request returned 400; this review did not independently rerun those probes.

## Browser-mediated FAPI 2.0 E2E (Playwright, added 2026-08-16; prior repository run, not rerun in this review)

`tests/Sentinel.Tests.Integration/Integration/Federation/` runs the full
interactive flow against a real Keycloak **26.6.4** container (repo-pinned
image, HTTPS 8443 with `infra/certs/`, `sentinel-dast` realm imported as-is,
headless Chromium via `Microsoft.Playwright` 1.52.0):

PAR (nonce + `dpop_jkt`) → browser login (`dast-victim-user`) → redirect to the
registered `http://localhost:8081/callback` (served by an in-fixture
`CallbackServer`, see below) → DPoP-bound token exchange → protected resource
(Keycloak userinfo).

| # | Asserted behavior | Repository-reported result (not independently rerun here) |
|---|---|---|
| 1 | PAR returns RFC 9126 `request_uri`, TTL ≤ 60 s | passes |
| 2 | Full flow issues a code, `token_type=DPoP`, `cnf.jkt` == the `dpop_jkt` thumbprint sent in PAR | passes (sender constraint enforced) |
| 3 | `nonce` from PAR round-trips into the `id_token` | passes |
| 4 | DPoP proof without nonce and with a fabricated nonce are both accepted | passes — Keycloak 26.6.4 issues **no** `DPoP-Nonce` under this policy; the nonce claim is accepted but not validated |
| 5 | Reused `request_uri` is rejected | passes — **error page** (HTTP 400, no redirect, no `error` param) |
| 6 | Direct `/authorize` without PAR is rejected | passes — error page mentioning `request_uri` |
| 7 | Expired `request_uri` (60 s TTL) is rejected | passes — error page |
| 8 | Wrong PKCE verifier | passes — `400 {"error":"invalid_grant","error_description":"PKCE verification failed: Invalid code verifier"}` |
| 9 | `plain` PKCE method | passes — `400 Invalid parameter: code challenge method is not matching the configured one` |
| 10 | DPoP proof replay (`jti` reuse) against the Keycloak userinfo endpoint | documented — KC performs no jti-replay check of its own; Sentinel's Redis-backed `JtiReplayCache` covers replay rejection |

Corrections applied to the original ADR-2026-004 plan after the prior live probing described in this document:

1. **`nonce` is required** in the pushed authorization request — authorize
   rejects PAR without it (`Missing parameter: nonce`). The client always
   generates one.
2. **Enforcement violations surface as Keycloak error pages**, not OAuth error
   redirects — the suite detects the rendered page.
3. **No `DPoP-Nonce` is ever issued** — the nonce challenge-response path in
   `Fapi2BrowserClient` exists for RFC 9449 completeness but is a no-op here;
   tests assert absence.
4. **Playwright route interception does not catch 302-followed navigations**
   (a prior empirical run on 1.52.0 reported that the redirect request is sent un-routed and fails with `ERR_CONNECTION_REFUSED`). The callback is served by an in-test
   `CallbackServer` (raw `TcpListener` on `127.0.0.1:8081` answering empty
   200s) instead — this is the ADR's "dummy app", embedded in the fixture.
5. **`Microsoft.Playwright` requires reflection-based System.Text.Json** for
   its driver protocol; the repo-wide
   `JsonSerializerIsReflectionEnabledByDefault=false`
   (`Directory.Build.props`) breaks `Playwright.CreateAsync`. The opt-out is
   scoped to `Sentinel.Tests.Integration.csproj` only; production sources keep
   source-generated serialization.
6. The DAST realm needs **no changes** for the suite: `sentinel-dast-victim`
   (public, PAR-required, PKCE S256, DPoP-bound, redirect
   `http://localhost:8081/callback`) and `dast-victim-user` already exist;
   `webauthn-register` (default action) does not interfere with this user.

Run locally: `dotnet build tests/Sentinel.Tests.Integration -c Release`, then
`powershell -NoProfile -ExecutionPolicy Bypass -File
tests/Sentinel.Tests.Integration/bin/Release/net11.0/playwright.ps1 install
chromium`, then `dotnet test tests/Sentinel.Tests.Integration -c Release
--no-build --filter "Category=E2E"`. CI: the `test-suites` matrix builds the
Integration project and installs Chromium with `--with-deps` before testing.

## Gaps (documented deviations)

1. **Interactive login DPoP in the Sentinel runtime**: the repository documents a prior Playwright run described as end-to-end (PAR + PKCE S256 + DPoP against a real client); this review did not rerun it. What is still missing is the runtime-side
   (backend-for-frontend) browser-layer proof signing, so Sentinel's own
   interactive logins cannot yet present DPoP proofs at the token endpoint.
2. **holder-of-key (mTLS)**: `holder-of-key-enforcer` is intentionally not in
   the profiles — no mTLS ingress is provisioned, and enabling it yields
   `400 Client Certification missing for MTLS HoK Token Binding`. Configured
   mTLS is a prerequisite.
3. **PAR client flow**: the repository configuration deploys `secure-par-content` in `sentinel-dast` (`sentinel-dast.json:231`) and sets `require.pushed.authorization.requests: true` for the main-realm `sentinel-api-client` (`sentinel.json:260`); live behavior was not independently rerun in this review. The Sentinel runtime contains no PAR **client** implementation (the `/protocol/openid-connect/par` POST) — any API-driven browser flow that cannot push needs the PAR client-side work before interactive login is exercised against this posture.
4. **DAST realm**: `sentinel-dast` deliberately omits `reject-ropc-grant` /
   `reject-implicit-grant` — `sentinel-dast-victim` uses ROPC by design for
   gray-box scanning.

## Re-import check

```powershell
# after any realm edit, confirm enforcement actually survived import:
curl.exe -k -s https://<kc>/admin/realms/sentinel -H "Authorization: Bearer $token" |
  ConvertFrom-Json | % { $_.clientPolicies.policies.Count; $_.clientProfiles.profiles.Count }
# expect: 1 and 1 - a 0 proves the wrong-slot mistake returned
```