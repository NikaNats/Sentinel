<div align="center">
  <h1>
    <picture>
      <source srcset="Logo/Logo.svg" type="image/svg+xml">
      <img src="Logo/Logo.png" alt="Sentinel Logo" width="200">
    </picture>
    <br>
    Sentinel
  </h1>
  <p><strong>Sentinel Security Framework for ASP.NET Core enforcing sender-constrained token validation.</strong></p>
  <p>Aligned with FAPI 2.0 Baseline and Advanced hardening goals.</p>
</div>

**Try a protected API with a real Keycloak issuer** from the repository root with `python samples/demo/run.py`.
See the [demo prerequisites, .NET template and migration profiles](samples/demo/README.md) and [standalone Compose template](templates/README.md).

Sentinel is a Sentinel Security Framework for ASP.NET Core that enforces sender-constrained token validation patterns aligned with FAPI 2.0 Baseline and Advanced hardening goals.

Sentinel ships purely as versioned, deterministic, strong-name signed NuGet packages (`.nupkg` / `.snupkg`). The reference host (`samples/Sentinel.Sample.MinimalApi`) is strictly a developer demonstration and testing harness — not a production server. Downstream enterprise applications consume the libraries and provide their own host composition root.

## Installation

Start with the [consumer guide](docs/nuget-adoption.md) for feed selection, migration from
Bearer, a DPoP client and measured test results. Use the version of a verified release.
The commands below expect a configured package source. A successful main build alone
does not publish packages.

```bash
dotnet add package NikaNats.Sentinel.AspNetCore
```

For a .NET 10 resource server, call `builder.AddSentinel()` before building and `app.UseSentinel()`
before mapping endpoints. Follow the [one-package quick start](src/README.nuget.md#minimal-host)
for issuer, audience, TLS Redis and secret configuration. The default and fallback policies require
DPoP authentication. Access-token single-use is opt-in.

The sample under `samples/Sentinel.Sample.MinimalApi` demonstrates lower-level integration and additional features.

## Specifications And Delivery Artifacts

- Specification: [SPEC-0001 - User Authentication and Token Issuance](./.specify/specs/SPEC-0001-auth-token-issuance.md)
- Implementation plan: [PLAN-0001 - Auth Implementation](./.specify/plans/PLAN-0001-auth-implementation.md)
- Task breakdown: [TASK-0001 - Auth Implementation Tasks](./.specify/tasks/TASK-0001-auth-implementation.md)

## Comprehensive Documentation Suite

**Production-grade documentation for all audiences.** Start with the [Documentation Index](./docs/README.md).

| Document | Audience | Purpose |
|----------|----------|---------|
| [02-ARCHITECTURE.md](./docs/02-ARCHITECTURE.md) | Architects, Engineers | 10 Architecture Decision Records (ADRs) explaining DPoP, replay cache, rate limiting, nonce management, middleware ordering, idempotency, and operational design |
| [SDK_LESS_INTEGRATION_GUIDE.md](./docs/SDK_LESS_INTEGRATION_GUIDE.md) | Client Developers | Complete language-agnostic HTTP/REST integration guide with DPoP proof wire-formats and full end-to-end examples |
| [LIVING_THREAT_MODEL.md](./docs/LIVING_THREAT_MODEL.md) | Security Teams, Auditors | 21 identified threats across 7 categories with mitigation analysis, likelihood × impact matrix, and residual risk assessment |
| [08-OPERATIONS-RUNBOOK.md](./docs/08-OPERATIONS-RUNBOOK.md) | SRE, SOC, On-Call | Monitoring, alerting, incident response procedures, troubleshooting guides, and maintenance checklists with bash/PowerShell commands |
| [09-COMPLIANCE-AND-TRACEABILITY.md](./docs/09-COMPLIANCE-AND-TRACEABILITY.md) | Compliance, Auditors | Compliance framework mapping (OAuth 2.0, JWT, DPoP RFC 9449, FAPI 2.0 Baseline) with 40+ audit checklist items |
| [OPENAPI_3_1.yaml](./docs/OPENAPI_3_1.yaml) | API Consumers | Formal OpenAPI 3.1 specification; machine-readable API contract for SDK generation and API gateway integration |
| [05-CONFIGURATION-REFERENCE.md](./docs/05-CONFIGURATION-REFERENCE.md) | Developers, DevOps | Directory.Build.props explanation, build workflow, code analysis policy, AOT/reproducibility, and troubleshooting |

**Quick Start by Role:**
- **Client Developer:** Start with [SDK_LESS_INTEGRATION_GUIDE.md](./docs/SDK_LESS_INTEGRATION_GUIDE.md) and [OPENAPI_3_1.yaml](./docs/OPENAPI_3_1.yaml)
- **SRE / Operations:** Start with [08-OPERATIONS-RUNBOOK.md](./docs/08-OPERATIONS-RUNBOOK.md)
- **Security / Compliance:** Start with [LIVING_THREAT_MODEL.md](./docs/LIVING_THREAT_MODEL.md) and [09-COMPLIANCE-AND-TRACEABILITY.md](./docs/09-COMPLIANCE-AND-TRACEABILITY.md)
- **Architect / Lead Engineer:** Start with [02-ARCHITECTURE.md](./docs/02-ARCHITECTURE.md)
- **Developer / DevOps:** Start with [05-CONFIGURATION-REFERENCE.md](./docs/05-CONFIGURATION-REFERENCE.md)

## Implementation Status

| Area | Status | Notes |
|---|---|---|
| API host and middleware pipeline | Implemented | Security middleware chain and centralized exception handling are active |
| JWT validation and policy authorization | Implemented | Issuer, audience, lifetime, algorithms, ACR and scope enforcement |
| DPoP proof validation | Implemented | htm, htu, iat window, typ, alg, jwk, cnf.jkt checks; RFC 9449 compliant nonce challenge-response |
| Replay protection | Implemented | Atomic Redis-backed jti cache (SET NX), fail-closed behavior, 60s TTL alignment with token lifetime |
| DPoP nonce management | Implemented | Per-JWK-thumbprint rotating nonce; atomic compare-delete consumption; 60s TTL |
| mTLS token binding | Implemented | cnf.x5t#S256 compared with presented client certificate hash; optional second factor |
| Rate limiting | Implemented | Process-local IP and authenticated identity limits; per-anonymous-IP isolation |
| Idempotency enforcement | Implemented | Logout idempotency with state machine (IN_PROGRESS→409, COMPLETED→204) |
| Session management | Implemented | Refresh token rotation; session blacklist on logout; TTL aligned with Keycloak (8h default) |
| OpenTelemetry and metrics endpoint | Implemented | Tracing, metrics counters/histograms, Prometheus scrape endpoint; security event telemetry |
| Integration and unit testing | Implemented (repository-reported) | Historical snapshot: 496 tests across 8 suites, 100% pass rate; not independently rerun by the current documentation review. Treat this as a historical repository claim, not a current result. |
| Full OAuth PAR and PKCE orchestration endpoint set | Planned/Externalized | Keycloak-driven flow orchestration remains infrastructure and client-driven |

## Architecture Overview

### Runtime Pipeline

The API pipeline applies controls in a defense-in-depth sequence:

1. Global exception handler and problem details formatting
2. Sliding-window IP quota before authentication
3. Security response headers
4. DPoP validation (signature, method, URI, nonce and access-token binding)
5. JWT authentication
6. Sliding-window quota per authenticated issuer and subject, with IP fallback
7. mTLS certificate binding middleware (optional cnf.x5t#S256 validation)
8. ACR presence validation middleware
9. Authorization policy enforcement (scope, ACR requirements per endpoint)
10. Controller endpoint execution
11. Response headers (DPoP-Nonce for next request rotation)
12. Prometheus scrape endpoint (/metrics)

### Core Security Components

- **DPoP validator** enforces RFC 9449 compliance: validates proof signature, type, algorithm, htm/htu binding, iat freshness (±60s), jti proof replay via atomic Redis cache, and per-thumbprint nonce consumption
- **Replay cache** stores JWT jti and proof jti with atomic SET NX (When.NotExists) semantics; fail-closed returns 503 on Redis unavailability
- **Nonce store** manages per-JWK-thumbprint rotating nonces; atomic compare-delete transaction prevents consumption race; challenges issue fresh nonce on stale/consumed mismatches
- **Rate limiter** implements dual-partition chained enforcement: identity partition (sub+client_id or per-IP if anonymous) and always-present IP partition; 429 response includes Retry-After header
- **Security event emitter** produces structured OpenTelemetry Activity events with correlation IDs for SIEM pivoting
- **ACR and scope authorization handlers** apply fine-grained policy checks at endpoint level using claims validation

## Repository Layout

```text
Sentinel/
|- Sentinel.slnx
|- Directory.Build.props               ← Centralized build config (all projects inherit)
|- docker-compose.yml
|- Makefile
|- docs/
|  |- README.md                         ← Documentation index
|  |- 02-ARCHITECTURE.md                   ← ADRs (10 decisions)
|  |- SDK_LESS_INTEGRATION_GUIDE.md     ← Client integration (5 languages)
|  |- LIVING_THREAT_MODEL.md            ← Security threat analysis (21 threats)
|  |- 08-OPERATIONS-RUNBOOK.md               ← Operational procedures
|  |- 09-COMPLIANCE-AND-TRACEABILITY.md        ← Regulatory framework mapping
|  |- OPENAPI_3_1.yaml                  ← API specification (OpenAPI)
|  |- 05-CONFIGURATION-REFERENCE.md      ← Build config explanation & workflow
|- artifacts/                           ← Centralized build output (bin/obj)
|  |- bin/
|  |- obj/
|- infra/
|  |- keycloak/
|     |- realms/
|        |- sentinel.json
|- .github/
|  |- workflows/
|  |- agents/
|  |- prompts/
|- .specify/
|  |- specs/
|  |- plans/
|  |- tasks/
|- src/
|  |- Sentinel.Domain/
|  |- Sentinel.Application/
|  |- Sentinel.Infrastructure/
|  |- Sentinel.AspNetCore/
|- tests/
|  |- Sentinel.Tests.Unit/
|  |- Sentinel.Tests.Integration/
|  |- Sentinel.Tests.Security/
|  |- Sentinel.Tests.DPoP/
|  |- Sentinel.Tests.Session/
|  |- Sentinel.Tests.SSF/
|  |- Sentinel.Tests.Concurrency/
|  |- Sentinel.Tests.Acceptance/
|  |- Sentinel.Contracts/
```

## Technology Stack

| Component | Version | Usage |
|---|---|---|
| .NET SDK | 10.0 | Build and runtime |
| ASP.NET Core | 10.0 packages | API framework and middleware |
| Keycloak | 26.6.4 image in compose | Authorization server and realm management |
| Redis | 7.4 alpine | Replay cache backing store |
| OpenTelemetry | 1.17.0 packages (Prometheus exporter 1.13.1-beta.1) | Tracing, metrics, exporter integration |
| xUnit + Testcontainers | Current project references | Unit and integration validation |

## Prerequisites

- Windows, Linux, or macOS development environment
- .NET 10 SDK installed
- Docker Desktop or Docker Engine
- Optional: Trivy for image vulnerability scanning

## Build Configuration

**Directory.Build.props** provides centralized configuration for all projects:

| Feature | Setting | Purpose |
|---------|---------|---------|
| **Framework** | `TargetFramework: net10.0` | .NET 10 (LTS), pinned SDK 10.0.302 via global.json |
| **Code Analysis** | `AnalysisMode: All` | Aggressive code quality checks (catch issues early) |
| **Warnings as Errors** | Release/CI only | Zero-warning policy; enforced at CI stage |
| **AOT Compatibility** | Enabled for executables | Native AOT readiness; trim-safe code analysis |
| **Security** | NuGetAudit, ControlFlowGuard | Block vulnerable packages; enable Control Flow Guard |
| **Reproducible Builds** | `Deterministic: true` | Dev machine binary = CI binary (no variance) |
| **Language** | `Nullable: enable`, `ImplicitUsings: enable` | Modern C# with strict null safety |
| **Lock Files** | `RestorePackagesWithLockFile: true` | Frozen transitive dependencies for reproducibility |

All projects inherit these settings automatically; overrides in individual .csproj only when necessary.

## Quick Start

### Protect an existing ASP.NET Core API

Install the resource server package in a .NET 10 web project.

```bash
dotnet add package NikaNats.Sentinel.AspNetCore
```

Copy [Program.cs](samples/Sentinel.Sample.QuickStart/Program.cs) and adapt
[appsettings.json](samples/Sentinel.Sample.QuickStart/appsettings.json) to your HTTPS issuer,
audience and TLS Redis endpoint. The checkout uses a project reference. The packaged
[setup guide](src/README.nuget.md#minimal-host) uses the same code and configuration.

Supply `Sentinel__Redis__Password` and `Sentinel__PrivacyPepper` from your secret manager.
Generate the pepper once per environment with `openssl rand -base64 32` and share it across replicas.
Run the checkout with `dotnet run --project samples/Sentinel.Sample.QuickStart --urls https://localhost:50443`.
The protected `/private` route requires a DPoP-bound access token and a fresh proof.

### Explore the advanced sample locally

From the repository root, generate the demo certificates **only on first setup**.
Running the generator again replaces the demo CA and keys.

```bash
bash infra/certs/generate-certs.sh
docker compose up -d redis keycloak
dotnet run --project samples/Sentinel.Sample.MinimalApi --launch-profile Sentinel.Sample.MinimalApi
```

Open [Scalar](https://localhost:50341/docs) with a trusted .NET development certificate.
Alternatively run `docker compose up -d --build` and visit [the loopback demo](http://localhost:5260/docs).
Use `docker compose down` to stop the stack. Compose is for local development only.

Development generates temporary keys when omitted. Restarting loses access to data encrypted
with those keys. Configure a real CAPTCHA secret to exercise verification. Scalar, OpenAPI
and Prometheus scraping routes are Development-only. Configure OTLP for deployed telemetry.

For selective disclosure, POST to `/v1/profile/nonce`. Include the returned text in the
holder-signed key binding JWT as `nonce` and in the `X-SD-JWT-Nonce` header on GET
`/v1/profile`. Send the presentation as a Bearer credential. The challenge expires in
two minutes and can be redeemed once.

### Deploying the advanced host

Inject independent 32-byte Base64 values for `Sentinel__PrivacyPepper` and
`Cryptography__KeyRing__default`, plus `Sentinel__Security__Captcha__SecretKey`.
The Helm runtime Secret uses `privacy-pepper`, `encryption-key` and `captcha-secret`.
For local DAST runs export `DAST_PEPPER`, `DAST_AES` and `DAST_CAPTCHA` before Compose.
Set `Sentinel__Redis__EndPoint`, Redis credentials, `Keycloak__Authority` and
`Keycloak__Audience` for your environment. Configure trusted proxy CIDRs explicitly
under `Sentinel:Mtls:TrustedProxies`. For private PKI, supply a readable
`Security__TrustedRootCaPath` and ensure certificate DNS names match the configured host.

## Strong-Name Signing (Hybrid Model)

Sentinel enforces strong-name signing across all assemblies. Local development uses `PublicSign` with `Sentinel.public.snk` (committed to source control) when the private key is unavailable or when building on non-Windows systems, while CI/CD release builds perform full signing with a private key injected via secrets.

To prevent `InternalsVisibleTo` cryptographic conflicts with unsigned test projects during active local development, assembly signing is conditionally enabled **only during official release packaging**.

### Generate Strong-Name Keys (Local Security Administration)

```powershell
sn -k Sentinel.snk
```

### Extract Public Key (For PublicSign Scenarios)

```powershell
sn -p Sentinel.snk Sentinel.public.snk
```

### Compile and Package with Strong-Name Signing
To build and package the production NuGet libraries with strong-name signing enabled, pass the SignSentinelRelease=true property:
```powershell
dotnet pack Sentinel.slnx -c Release -p:SignSentinelRelease=true -o ./artifacts
```

### CI/CD Secure Signing (GitHub Actions)

1. Store the base64-encoded Sentinel.snk in GitHub Secrets (for example SENTINEL_SNK_BASE64).
2. In .github/workflows/security-pipeline.yml, decode the secret into the workspace before the build:

```yaml
- name: Restore strong-name key (Staging/Release Only)
  if: ${{ secrets.SENTINEL_SNK_BASE64 != '' }}
  shell: bash
  run: echo "$SENTINEL_SNK_BASE64" | base64 -d > Sentinel.snk
  env:
    SENTINEL_SNK_BASE64: ${{ secrets.SENTINEL_SNK_BASE64 }}
```

This keeps the private key out of source control while ensuring release builds are fully signed.

## Make Targets

```text
make build      # locked restore + release build
make test       # run all tests
make mutation   # run mutation tests for DPoP-critical paths
make lint       # dotnet format verification
make sec-scan   # build image + trivy scan (critical/high)
make up         # docker-compose up --build -d
make down       # docker-compose down -v
make all        # build + lint + test + sec-scan
```

## Mutation Testing (Security Gate)

Mutation testing is configured for DPoP-critical code paths via Stryker.NET.
To avoid "Test Scope Leaks" and ensure sub-minute execution, always run Stryker from inside the specific test project directory:

```powershell
dotnet tool restore
cd tests/Sentinel.Tests.DPoP/
dotnet stryker --config-file ../../stryker-config.json --project Sentinel.DPoP.csproj
```

Baseline gate thresholds:
- break: 70
- low: 70
- high: 85

## Configuration Reference

Minimum required keys:

| Key | Purpose | Example |
|---|---|---|
| ConnectionStrings:Redis | Replay cache backend | localhost:6379 |
| Keycloak:Authority | Token issuer authority | https://localhost:8443/realms/sentinel |
| Keycloak:Audience | Expected access token audience | sentinel-api |
| Keycloak:RequireHttpsMetadata | Dev metadata over HTTP toggle | false (development only) |
| FeatureFlags:Auth:DpopFlow | Feature toggle placeholder | true |

Notes:
- Production deployments should keep HTTPS metadata required.
- Redis availability is part of the security boundary; service degrades fail-closed for replay-protected flows when unavailable.

## API Surface

### Profile Endpoint

- GET /v1/profile (mounted under the `v1` security prefix in the sample host)

Behavior:
- `AllowAnonymous` + IP rate-limited via the `profile` limiter, so it is reachable without authentication — not a protected policy endpoint. Be aware also uses the SD-JWT presenter for presentation-format bearer tokens.
- With a valid authenticated JWT carrying the `profile` scope: returns:

```json
{
    "sub": "subject-id",
    "acr": "acr2"
}
```

- Unauthenticated: `401`; authenticated without `profile` scope: `403`.

## Security Controls

Implemented RFC 9449 (DPoP) + FAPI 2.0 Baseline hardening controls:

**JWT Validation:**
- Issuer and audience required; validated against Keycloak realm configuration
- Lifetime required with zero clock skew tolerance
- Signed tokens required; algorithm allow-list restricted to ES256, RS256, PS256
- JTI (JWT ID) replay detection: stored in Redis cache with TTL matching token lifetime (60s)
- Duplicate JTI rejection: return 503 Service Unavailable (fail-closed)

**DPoP Proof Validation (RFC 9449):**
- Token and proof format validation
- Type must be `dpop+jwt`; algorithm restricted to ES256, RS256, PS256
- Embedded public JWK required; private key material rejected
- Signature validated against embedded JWK
- `htm` (HTTP method) and `htu` (HTTP URI) binding enforced and compared to request
- `iat` freshness window enforced (±60 seconds clock skew tolerance)
- Access token `cnf.jkt` must match proof JWK thumbprint (S256)
- Proof JTI replay blocked with atomic Redis SET NX (When.NotExists) cache
- Per-JWK-thumbprint nonce required in proof claims
- Atomic nonce consumption via Redis transaction compare-delete (prevents reuse)

**Nonce Challenge-Response (RFC 9449 §4.3):**
- Server-issued nonce included in `DPoP-Nonce` response header
- Nonce tied to client's JWK thumbprint; per-identity nonce sequence
- Nonce lifetime: 60 seconds; expiration triggers challenge re-issuance
- Initial unauthenticated request returns 401 Unauthorized + nonce challenge (`WWW-Authenticate: DPoP error="use_dpop_nonce"`)
- Client includes nonce in next proof; server validates before consumption
- Stale/consumed nonce triggers new challenge issuance with fresh nonce
- Client must update cached nonce from every response header

**Access Token Replay Defense:**
- JTI claim required and enforced
- Duplicate JTI within token lifetime (60s) rejected
- Redis outage triggers fail-closed behavior (503 Service Unavailable)

**mTLS Sender-Constraining (Optional):**
- `cnf.x5t#S256` validated against presented client certificate SHA-256 hash
- Enables optional second-factor binding (mTLS + DPoP)

**Rate Limiting:**
- The sample applies both quotas per process. Configure shared quotas separately for multiple replicas.
- The early IP limit defaults to 100 requests per 10 seconds.
- The limit after authentication defaults to 20 requests per 10 seconds per issuer and subject. Anonymous requests share a quota by IP.
- Exhausted quotas return 429 with a `Retry-After` header.

**Session Management:**
- The Keycloak adapter expects both an access token and a refresh token on success. Configure rotation at the provider.
- Redeem caller-bound grants directly with Keycloak. The adapter rejects inbound proofs and supports server-owned grants only. Restrict access to the sample refresh route before deploying with server-owned grants.
- Mount a protected RSA PKCS#8 DER private key (at least 2048 bits) and set `Keycloak__DpopPrivateKeyPath` to its path on each replica of the same client. The key loads once per singleton. Without this setting, restarts lose the ephemeral key. Changing the key requires new grants for sessions bound to the previous key.
- Session blacklist on logout with TTL aligned to Keycloak `SsoSessionMaxLifespanSeconds` (default 8 hours)
- Idempotency enforcement on logout: `Idempotency-Key` header required
- Idempotency state machine: IN_PROGRESS (409) vs COMPLETED (204) distinction
- Backchannel logout support (Keycloak-initiated session termination)

**HTTP Response Hardening:**
- HSTS (HTTP Strict-Transport-Security): 1 year max-age
- CSP (Content-Security-Policy): restrict inline scripts, external resources
- X-Content-Type-Options: nosniff (prevent MIME-type sniffing)
- X-Frame-Options: DENY (prevent clickjacking)
- X-XSS-Protection: 1; mode=block (browser XSS filter)
- Referrer-Policy: strict-origin-when-cross-origin
- Permissions-Policy: restrict API capabilities
- Cache-Control: no-store, must-revalidate (prevent caching of sensitive responses)
- Server and X-Powered-By headers removed

**OpenTelemetry Security Telemetry:**
- Security events emitted as Activity events with structured attributes
- Events: `security:ssf_auth_failed`, `security:acr_stepup_triggered`, `security:fips_mode_enabled`
- W3C Trace Context for correlation across distributed components
- Sensitive data excluded from attributes (PII masking)

## Observability

### Tracing

- Activity source: Sentinel.Auth.Tracing
- Includes DPoP validation and replay cache operations

### Metrics

- Meter: Sentinel.Auth.Metrics
- Counters:
    - auth.dpop.failures
    - auth.jti.replays_total
    - auth.token.issued
- Histogram:
    - auth.token.validation.duration

### Operational Signals

- Security events include correlation IDs for SIEM pivoting
- Replay and auth failure events map to runbook actions in docs/runbooks/auth-token-issuance.md

## Testing Strategy

### Unit Tests

Focus areas:
- DPoP validator acceptance and replay rejection
- DPoP nonce store read-without-delete, atomic storage with clobber-safety, atomic consume-if-matches
- JTI replay cache atomic SET NX (When.NotExists) semantics and TTL handling
- Refresh token rotation and reuse detection
- mTLS binding checks with cert/no-cert branches
- ACR authorization ranking behavior
- Idempotency state machine (IN_PROGRESS vs COMPLETED branches)
- Security response header enforcement

### Integration Tests

Focus areas:
- End-to-end FAPI 2.0-oriented authenticated flow with DPoP proof per request (repository-described scenario; external conformance is not established here)
- DPoP nonce challenge flow: unauthenticated 400 → nonce in header → prove with nonce → success
- Token replay detection (JTI already used within 60s window)
- DPoP proof replay detection (proof JTI + nonce reuse)
- Refresh token rotation and reuse detection (family tree)
- Expired token rejection
- Invalid audience rejection
- Missing required scope rejection
- Insufficient ACR rejection
- Rate limiter behavior: per-identity saturation, per-IP saturation, anonymous per-IP isolation
- DPoP key mismatch attack scenario rejection
- Real Keycloak integration (non-DPoP binding tests)

**Historical repository-reported test snapshot:** the root `README.md` lists “496 tests passing (100% pass rate)” across eight suites. This documentation review did not rerun that snapshot; the separate seven-assembly VSTest batch recorded in [docs/diagrams/README.md](docs/diagrams/README.md) returned exit 1 for every inner suite. Treat the 496/8/100% figures as repository-reported, not current execution evidence.

### Acceptance Tests (Reqnroll E2E)

Acceptance tests validate end-to-end user journeys (such as high-value finance wire transfers under FAPI 2.0 bounds and continuous CAEP session revocations over SSF) against the live running API gateway.

The entire test lifecycle is **fully automated**. When you run the tests, the suite dynamically spins up the required local Docker containers (Redis + Keycloak), compiles and launches the self-hosted Minimal API on port `5260`, executes the scenarios, and cleanly tears down all resources upon completion.

To execute the acceptance suite, simply run:

```bash
dotnet test tests/Sentinel.Tests.Acceptance/Sentinel.Tests.Acceptance.csproj -c Release
```

### Security Testing Suites

#### 1. Security Scenarios Integration Tests

End-to-end attack scenarios against a live Testcontainers-backed stack:
token replay, symmetric-key/algorithm confusion, invalid audience, missing
scope, cross-subject access, mTLS-bound document deletion, and more:

```bash
dotnet test tests/Sentinel.Tests.Integration/Sentinel.Tests.Integration.csproj \
  --configuration Release \
  --filter "FullyQualifiedName~SecurityScenarioTests" \
  --logger "console;verbosity=detailed"
```

#### 2. DAST Suite (OWASP ZAP + Nuclei + gate evaluation)

Full-stack dynamic scans against the live compose stack via the DPoP signing
proxy. Steps and artifact names mirror `.github/workflows/dast-release-gate.yml`
(see `docs/PENTEST_PROGRAM.md` for the complete program):

```bash
# 1. Generate test certificates
bash infra/certs/generate-certs.sh

# 2. Spin up stack with the DAST overlay
docker compose -f docker-compose.yml -f infra/dast/docker-compose.dast.yml \
  --profile dast up -d --build
bash infra/dast/scripts/wait-for-stack.sh
bash infra/dast/scripts/seed-test-data.sh

# 3. OWASP ZAP active scan (through the DPoP proxy)
mkdir -p artifacts
docker run --rm --network sentinel-fapi2-stack_default \
  -v "$PWD/infra/dast/zap:/zap/wrk/zap:ro" \
  -v "$PWD/docs:/zap/wrk/docs:ro" \
  -v "$PWD/artifacts:/zap/wrk/artifacts" \
  ghcr.io/zaproxy/zaproxy:stable zap.sh -cmd \
    -autorun /zap/wrk/zap/zap-automation-plan.yaml

# 4. Nuclei — unauthenticated surface
docker run --rm --network sentinel-fapi2-stack_default \
  -v "$PWD/infra/dast/nuclei:/nuclei/cfg:ro" -v "$PWD/artifacts:/artifacts" \
  projectdiscovery/nuclei:latest \
  -config /nuclei/cfg/nuclei-config.yaml -t /nuclei/cfg/templates \
  -exclude /nuclei/cfg/templates/sentinel-sqli.yaml \
  -exclude /nuclei/cfg/templates/sentinel-xss.yaml \
  -exclude /nuclei/cfg/templates/sentinel-ssrf.yaml \
  -exclude /nuclei/cfg/templates/sentinel-mass-assignment.yaml \
  -u http://sentinel-api:8080 \
  -se /artifacts/nuclei-unauth.sarif -o /artifacts/nuclei-unauth.txt

# 5. Nuclei — authenticated surface (through the DPoP proxy)
docker run --rm --network sentinel-fapi2-stack_default \
  -v "$PWD/infra/dast/nuclei:/nuclei/cfg:ro" -v "$PWD/artifacts:/artifacts" \
  projectdiscovery/nuclei:latest \
  -config /nuclei/cfg/nuclei-config.yaml -t /nuclei/cfg/templates \
  -exclude /nuclei/cfg/templates/sentinel-dpop-bearer-downgrade.yaml \
  -exclude /nuclei/cfg/templates/sentinel-dpop-missing-proof.yaml \
  -u http://dast-auth-proxy:8080 \
  -se /artifacts/nuclei-auth.sarif -o /artifacts/nuclei-auth.txt

# 6. Evaluate release gates (zero HIGH/CRITICAL = pass)
bash infra/dast/scripts/evaluate-gates.sh
```

Artifacts: `artifacts/zap-report.html`, `zap-report.sarif`, `zap-report.json`,
`zap-summary.txt`, `nuclei-unauth.txt`, `nuclei-auth.txt` (+ `.sarif`).

#### 3. DPoP Protocol-Level Tests

RFC 9449 (DPoP — Demonstrating Proof-of-Possession) unit/integration tests
covering proof validation, nonce challenge-response, and token-theft/replay
protection:

```bash
dotnet test tests/Sentinel.Tests.DPoP/Sentinel.Tests.DPoP.csproj
```

## Containerization And Runtime Hardening

- Multi-stage Docker build with locked restore and release publish
- Runtime image runs as non-root user 1654
- DOTNET_EnableDiagnostics disabled in container runtime
- Kestrel configured for TLS 1.3 and delayed client certificate mode
- FIPS compatibility switch enabled; Linux FIPS kernel flag is detected and logged

### Local Helm verification

Enable Kubernetes in Docker Desktop. Use PowerShell 7.4+, Helm 3 and kubectl
from the repository root. Generate disposable TLS files with
`bash infra/certs/generate-certs.sh` if they are missing.

```powershell
docker build -f samples/Sentinel.Sample.MinimalApi/Dockerfile -t sentinel-local:verify .
./tests/scripts/verify-local-chart.ps1
./tests/scripts/verify-local-chart.ps1 -RedisHA
```

Use `-RenderOnly` for the CI check of production values and release-specific
Redis DNS without a cluster. Both live runs submit production manifests for
server-side dry run and install the development chart in a temporary namespace
on the `docker-desktop` context. They verify that runtime secrets survive an
upgrade to two ready API replicas and request namespace deletion on exit.

The default run uses standalone Redis. The `-RedisHA` run uses three Redis
nodes with Sentinel, requests a planned failover, waits for replication, then
checks for fresh API readiness writes on the promoted primary. It uses temporary
volumes and disposable credentials. Set the deployment namespace with Helm
`--namespace`. The bundled Redis HA service and API use the same release name
and namespace. For external Redis, disable bundled Redis and Redis HA and supply
`api.config.redis.endpoint` and, for an external Sentinel pool, `api.config.redis.serviceName`.

The sample shares a disposable TLS certificate between
services for this check. Production deployments need separately managed secrets,
certificates and a production application image.

## Development Workflow

This project follows a spec-driven workflow with comprehensive documentation:

1. Define or refine security behavior in SPEC-0001 and living threat model ([LIVING_THREAT_MODEL.md](./docs/LIVING_THREAT_MODEL.md))
2. Plan implementation scope in PLAN-0001
3. Track execution in TASK-0001
4. Implement code and tests together (unit + integration)
5. Validate with the full test suite; the historical repository-reported `496 tests / 8 suites / 100%` snapshot is not a current result. Run the relevant suites and record each result before making a pass claim.
6. Run the separately configured vulnerability scan (the repository README's operator procedure mentions Trivy); no image scan was executed by this documentation review.
7. Update architecture documentation ([02-ARCHITECTURE.md](./docs/02-ARCHITECTURE.md)) when decisions change
8. Update operational runbooks ([08-OPERATIONS-RUNBOOK.md](./docs/08-OPERATIONS-RUNBOOK.md)) when behavior changes
9. Update compliance matrix ([09-COMPLIANCE-AND-TRACEABILITY.md](./docs/09-COMPLIANCE-AND-TRACEABILITY.md)) if standards impact
10. Update API specification if endpoints/schemas change ([OPENAPI_3_1.yaml](./docs/OPENAPI_3_1.yaml))

## Contributing Standards

All changes should:

1. Align with FAPI 2.0 Baseline and RFC 9449 (DPoP) specifications
2. Maintain or improve fail-closed security posture (e.g., 503 on cache unavailability, not bypass)
3. Include comprehensive tests for both happy path and abuse-path behavior
4. Maintain structured logging and OpenTelemetry telemetry semantics
5. Run the full test suite (unit + integration) and record the actual result before claiming a pass; the historical repository-reported `496 tests / 8 suites / 100%` figure is not a current result.
6. Run the configured security scan and record the scan scope/result; the operator procedure mentions Trivy, but no image scan was executed by this documentation review.
7. Update architecture decisions ([02-ARCHITECTURE.md](./docs/02-ARCHITECTURE.md)) if design rationale changes
8. Update threat model ([LIVING_THREAT_MODEL.md](./docs/LIVING_THREAT_MODEL.md)) if new threats identified
9. Update compliance matrix ([09-COMPLIANCE-AND-TRACEABILITY.md](./docs/09-COMPLIANCE-AND-TRACEABILITY.md)) if framework alignment changes
10. Update operational runbooks ([08-OPERATIONS-RUNBOOK.md](./docs/08-OPERATIONS-RUNBOOK.md)) if operational procedures change
11. Update API specification ([OPENAPI_3_1.yaml](./docs/OPENAPI_3_1.yaml)) if endpoints or schemas change
12. Update integration guide ([SDK_LESS_INTEGRATION_GUIDE.md](./docs/SDK_LESS_INTEGRATION_GUIDE.md)) if client-facing behavior changes

## Known Considerations

- The solution currently targets .NET 10 packages, which may introduce breaking changes before GA.
- HTTPS metadata validation is disabled in local development configuration and must be enforced in production.
- Some OAuth orchestration steps (e.g., PAR and PKCE client choreography) are primarily handled by Keycloak and external clients rather than API endpoints in this service.
- Redis is part of the security boundary; the service fails closed (returns 503) if Redis becomes unavailable, blocking all protected resource access until Redis recovers.
- DPoP nonce has 60-second lifetime; clients must handle nonce expiration gracefully by retrying with new nonce on 400 challenge responses.
- Keycloak rejects invalid grants. A rejection alone does not establish reuse or blacklist a session.
- Rate limiting uses per-identity (authenticated) or per-IP (anonymous) partitions; multi-IP coordinated attacks require upstream CDN/WAF mitigation (see [08-OPERATIONS-RUNBOOK.md](./docs/08-OPERATIONS-RUNBOOK.md) for DDoS procedures).
- See [LIVING_THREAT_MODEL.md](./docs/LIVING_THREAT_MODEL.md) for complete threat assessment and [02-ARCHITECTURE.md](./docs/02-ARCHITECTURE.md) for design rationale behind all security decisions.

## License

Distributed under the Apache-2.0 License. See LICENSE for more information.
