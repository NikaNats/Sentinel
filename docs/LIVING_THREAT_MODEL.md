# Sentinel Living Threat Model

> **Document ID**: LTM-0001
> **Last Updated**: 2026-06-16
> **Classification**: CONFIDENTIAL / INTERNAL USE ONLY
> **Review Cycle**: Quarterly + on any major protocol modification


## 1. System Context

Sentinel protects API access using high-performance, sender-constrained tokens, real-time session revocation propagation, and deep-verification pipelines. The scope of this threat model covers the following core modules:

- `Sentinel.DPoP` (DPoP Proof Validation Engine and FIPS 204 PQC Provider)
- `Sentinel.Session` (Session Lifecycle Management)
- `Sentinel.SSF` (Shared Signals Ingestion & CAEP Event Processor)
- `Sentinel.Rar` (RFC 9396 Rich Authorization Request Evaluator)
- `Sentinel.Redis` (Decoupled Distributed State Adapter)
- `Sentinel.AspNetCore` (Middleware Pipeline, Exception Shielding, and Failure Padding)
- `Sentinel.Infrastructure` (Envelope Cryptography, Hybrid Multi-tier Caching, and FIPS 140-3/FIPS 204 Native Layers)


## 2. Protected Assets

1.  **Access and Refresh Tokens:** Cryptographically bound bearer credentials.
2.  **DPoP Proof Integrity:** Ephemeral signatures and proof private-key binding semantics (`cnf.jkt`).
3.  **Session Blacklist & Replay Records:** Redis-backed security state, with PostgreSQL only as an optional hybrid session-blacklist adapter when explicitly registered.
4.  **SSF Event Trust Decisions:** Webhook signature and SHARED token verification secrets.
5.  **Authorization Detail Constraints:** Signed transaction bounds (RFC 9396) for financial transfers.
6.  **Security Telemetry & Metrics:** Anonymous diagnostics and correlation trace IDs (W3C).


## 3. Trust Boundaries

1.  **External Untrusted Clients ──► API Host:** Crosses the public Internet boundary (TLS 1.3 terminated at Ingress).
2.  **API Host ──► Caching/State Backends (Redis/Postgres):** Internal boundary (secured via private network policy + mTLS).
3.  **API Host ──► Identity Provider (Keycloak JWKS):** External boundary (secured via pinned HTTPS, custom root CA trust, and metadata caching).
4.  **Event Sender (IdP Webhook) ──► SSF Ingress:** External boundary (secured via signature checks + constant-time token comparison).
5.  **Internal Class Library Boundaries:** Strict logical decoupling between `Sentinel.Security.Abstractions` (Ports) and concrete Adapters.


## 4. Threat Inventory (STRIDE + DREAD)

| Threat ID | Threat Description | Category | Impact | Likelihood | Primary Mitigation |
|---|---|---|---|---|---|
| **T-01** | Access token replay / hijacking | Repudiation | High | Medium | JTI replay checks with fail-closed behavior on timeout. |
| **T-02** | DPoP proof replay / MITM interception | Repudiation | High | Medium | Proof JTI replay state + Nonce challenge-response rotation. |
| **T-03** | Nonce bypass / reuse under concurrent load | Tampering | High | Medium | Atomic Nonce consumption via Redis transaction compare-and-delete Lua script. |
| **T-04** | Authorization payload tampering (RAR bypass) | Tampering | High | Medium | Case-insensitive, precision-safe RAR-style transfer bounds filter. |
| **T-05** | SSF forgery or stale event replay | Spoofing | High | Medium | Signature/issuer/timing checks + constant-time webhook auth token compare. |
| **T-06** | **Timing Side-Channel Attacks (Timing Oracle)** | Info Leak | High | Low | **Constant-Time Failure Padding** + **Cryptographic Jitter Injection (0-15ms)** in DPoP middleware ($p\text{-value} > 0.05$). |
| **T-07** | **Denial of Service (DoS) via Malformed Tokens** | Availability | High | Medium | **Localized Exception Shielding** on JWT/JSON parsers preventing process-crashing unhandled exceptions. |
| **T-08** | Concurrency / Lock Races on Sliding Nonces | Tampering | High | Low | **Concurrency test shape** via Microsoft Coyote (1000+ thread interleaving iterations); this is not a proof that every race is absent. |
| **T-09** | Telemetry privacy leakage via naive IP logging | Info Leak | Medium | Low | HMAC-SHA256 based `SecurityContextHasher` for privacy-hardened pseudonymization. |
| **T-10** | Cache outage on security-critical checks | Availability | High | Medium | **Fail-closed semantics** on Redis/DB timeouts. Volatile caches (Nonces, JTIs) immediately fail closed. Session blacklisting uses `HybridSessionBlacklistCache` (PostgreSQL write-through + Redis fast-path) to preserve revocation states across cache-restart events. |
| **T-11** | **Future Quantum Cryptanalysis (Key Decryption)** | Spoofing | High | Low | **FIPS 204 Native ML-DSA** signature validation (`MlDsaSignatureVerifier.cs`) preventing classical key extraction by future quantum adversaries. |


## 5. Key Mitigations in Code

### 5.1 DPoP, Replay, and Post-Quantum Protection
- **DPoP Proof Validation:** Strict signature, type (`dpop+jwt`), `htm`, `htu`, and `iat` window (±60s) validation in `DpopProofValidator.cs`.
- **Post-Quantum Cryptography (FIPS 204):** Native .NET 10 `MLDsa` lattice-based signature verification (`MlDsaSignatureVerifier.cs`) with platform-level `IsSupported` safety gates; repository tests provide implementation evidence, but this review did not rerun them or establish live cryptographic proof.
- **Constant-Time Failure Padding:** Failed requests in `DpopValidationMiddleware` are padded and randomized; the intended mitigation is to reduce timing variance, while the repository's historical timing test is not current execution evidence.
- **Exception Shielding:** Localized `try-catch` blocks on JSON/JWT parsing entries (specifically `TryExtractProofDetails`) catch `ArgumentException` and `SecurityTokenException` and return `null`, preventing process-crashing DoS exploits on malformed headers.

### 5.2 Session and Revocation
- **Continuous Session Blacklisting:** In-request authorization paths check `ISessionBlacklistCache`. SSF webhooks and local logout paths converge on session invalidation.
- **Hybrid Write-Through Caching:** `HybridSessionBlacklistCache` is an optional adapter for hybrid session-blacklist persistence; when registered, it writes session revocations to PostgreSQL and Redis in parallel and can read through PostgreSQL after Redis misses or outages. The inspected reference host does not visibly register this decorator, so this is not proof that the production path uses PostgreSQL for session revocation.
- **Fail-Closed State Boundaries:** If all distributed state stores timeout or fail, the system throws `SessionBlacklistUnavailableException` or `ReplayCacheUnavailableException` and immediately fails closed, rejecting requests with formatted `ProblemDetails` via RFC 7807 serialization.

### 5.3 SSF Integrity & Concurrency Verification
- **SSF reference-host outcome boundary:** The framework endpoint declares 401 for `IsUnauthorized`, but the inspected reference-host adapter maps non-success `SecurityResult` values to `SsfProcessResult.Invalid`, yielding 400. Processor exceptions are also mapped to 400; Keycloak adapter methods that return `false` without throwing are currently discarded, so a provider-side failure can still yield 202. Treat live webhook acceptance and effective revocation as a verification item.
- **Concurrency test shape:** The CI matrix includes a Coyote-rewritten VSTest path for the Concurrency leg; this describes the test shape, not proof that every race or deadlock is absent.
- **Automated Reqnroll E2E acceptance workflow:** End-to-end scenarios (such as financial wire transfers and CAEP session revocations) are implemented; a run against a live host requires separate execution evidence.


## 6. Fail-Closed Expectations

The following are **mandatory, non-negotiable** security behaviors:

1.  **Replay or Blacklist state unavailable:** Reject request immediately (return 503/500).
2.  **Invalid/stale/malformed DPoP proof:** Reject request immediately (return 401).
3.  **SSF validation boundary:** Reject invalid/stale/malformed SETs. The framework declares 401, but the inspected reference-host adapter maps validation failure to a 400 processor result; verify the deployed host mapping.
4.  **Missing/invalid required Nonce:** Challenge immediately with a fresh Nonce (return 401), do not bypass.


## 7. Detection and Monitoring Priorities

1.  **Replay Detection Spikes:** Surges in duplicate `jti` or proof `jti` alerts.
2.  **DPoP Failure Ratio Increase:** Elevated rate of `401 Unauthorized` with `invalid_dpop_proof`.
3.  **`use_dpop_nonce` Surge Patterns:** Abnormal volume of Nonce challenge-responses (possible replay scanning).
4.  **SSF Rejection Trends:** Webhook signature or timing validation failures.
5.  **Cache Dependency Leakage/Latency/Error Rates:** Real-time monitoring of Redis response times and connection failures.


## 8. Residual Risks

1.  **Identity Provider Outage:** Outages in Keycloak JWKS endpoints will degrade trust-refresh and token-validation operations (acceptable dependency risk, mitigated via JWKS caching).
2.  **OpenAPI Contract Drift:** The OpenAPI contract is manually maintained and can drift from active route mappings if not release-gated (mitigated via route-audit CI gate).


## 9. Review Cadence and Triggers

Review and update this threat model:
- At each major release.
- After any modification to the authentication/authorization pipeline.
- After introducing new endpoint filters or changing cache/state storage behavior.
- Following any security incident postmortem.

### Required Synchronized Updates on Change:
1. `docs/02-ARCHITECTURE.md` (Design and pipeline changes)
2. `docs/09-COMPLIANCE-AND-TRACEABILITY.md` (Evidence paths and standards mapping)
3. `docs/05-CONFIGURATION-REFERENCE.md` (Build baselines and release gates)

---

## 10. Dynamic Verification (DAST) Mapping

The DAST workflow documents a test-only DPoP signing proxy
(`infra/dast/auth-proxy`) and a planned live-stack verification path. The
current review did not execute that workflow; a passing DAST or external FAPI
result requires separate evidence. See
`docs/PENTEST_PROGRAM.md` for tooling, posture, and exceptions.

| T-ID | Dynamic verification that must run before release | Gate evidence |
|---|---|---|
| T-01 | Authenticated token replay fixtures (jti consumed per request; proxy mints fresh per request) | Seed fixtures; ZAP authc; gate blocks High+ |
| T-02 | DPoP proof replay/MITM negative (duplicate proof, rotated nonce) | Sentinel DPoP negative Nuclei templates |
| T-03 | Nonce race loops under load | k6 SRE load suites + FAPI conformance |
| T-04 | RAR transfer tampering attempts | ZAP active scan over RAR-protected endpoints |
| T-05 | SSF webhook forgery/replay probes | Nuclei unauth direct surface |
| T-06 | Timing oracle characterization (padding 100-115 ms expected) | ZAP timing rules; RoE §3.5 |
| T-07 | Malformed/unparsable token fuzzing | Nuclei malformed-token cases + ZAP fuzzer |
| T-08 | Concurrent nonce consumption correctness | Coyote suite + conformance under load |
| T-09 | Header/session data leakage probes | Nuclei headers baseline template |
| T-10 | Cache-outage fail-closed behavior (Redis down → all 401) | Negative integration suites + Chaos Mesh gate (redis-kill, pg-partition, cascade at 5k RPS: 0 x 200, 401/503-only, zero 500 — validate-fail-closed.sh) |
| T-11 | ML-DSA verification correctness (FIPS 204) | `docs/MLDSA_AUDIT_CHECKLIST.md` independent review |

The DAST gate is a release blocker (Gate 5); HIGH/CRITICAL findings must be
fixed or formally risk-accepted before the release branch ships (per
Constitution §X.2).
