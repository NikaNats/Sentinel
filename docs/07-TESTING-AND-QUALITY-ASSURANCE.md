# 07 — Testing & Quality Assurance

> Sources: `tests/**`, `.github/workflows/security-pipeline.yml` (+ 8 sibling gate workflows), `stryker-config.json`, `docs/CODE_COVERAGE_GUIDE.md`, `Directory.Packages.props`. Test-count figures are as reported by the repository README; suite structure is verified from the tree and CI matrix.

## 1. Test Estate Overview

| Project | Kind | Focus (verified from files) |
|---|---|---|
| `Sentinel.Tests.Unit` | xUnit v3 unit | ~45 files: middleware behavior (`DpopValidationMiddlewareTests`, `DpopValidationMiddlewareSecurityTests`), crypto (`AesGcmEncryptionServiceTests`, `MlDsaSignatureVerifierTests`, `PrivacyPreservingHasherTests`, `SecurityContextHasherTests`), filters/stores (`IdempotencyFilter` via `RequireIdempotencyAttributeTests`, `InMemoryIdempotencyStoreTests`, `L1AntiFloodCacheTests`, `MtlsCertificateCacheTests`), Keycloak services, ACR pipeline (`AcrAuthorizationHandlerTests`, `AcrStepUpAuthorizationFilterTests`, `AcrValidationMiddlewareTests`, `StepUpAuthorizationResultHandlerTests`), resilience (`DpopStoreResilienceTests`, `DpopValidatorResilienceTests`, `FailFastResilienceTests`, `SsfEventProcessorResiliencyTests`), startup validation (`DpopStartupValidationTests`, `OpenIdConfigurationManagerRegistrationTests`), mTLS (`MtlsBindingMiddlewareTests`), TLS (`CaptchaTlsEnforcementTests`, `TlsEnforcement` coverage), telemetry (`DistributedTelemetryTests`, `SecurityEventEmitterTests`) |
| `Sentinel.Tests.DPoP` | xUnit unit | `DpopProofValidatorTests` (full check matrix), `DpopThumbprintComputerTests` (RFC 7638 vectors), helpers `TestJwtBuilder`, `FakeJtiReplayCache` |
| `Sentinel.Tests.Session` | xUnit unit | `SessionManagerTests`, `SessionContextTests` (fail-closed revocation) |
| `Sentinel.Tests.SSF` | xUnit unit | `SsfEventProcessorTests` + mocks (validator/revocation/blacklist) |
| `Sentinel.Tests.Concurrency` | xUnit + **Microsoft.Coyote** | `IdempotencyConcurrencyTests`; the CI Concurrency matrix leg uses a Coyote IL rewrite and VSTest replacement path (1000 iterations in the workflow step name) |
| `Sentinel.Tests.Integration` | xUnit + Testcontainers (Keycloak/PostgreSQL/Redis/Toxiproxy) | Auth flows, change-password, EF stores, hybrid blacklist, real-Keycloak flows, Redis provider, SD-JWT flows, security scenarios, SSF, TLS enforcement, Vault (provider + rotation), migration suites (`ComprehensiveMigrationTests`, `CrossVersionCompatibilityTests`, `MigrationChaosTests`, `MigrationResilienceTests`), crypto lifecycle (`JwksRotationIntegrationTests` + `RotatingJwksServer`), federation E2E (`RealParPkceDpopFlowTests` with Playwright, `TokenExchangeWithRealKeycloakTests`, `WebAuthnAal3CeremonyTests`, `WebAuthnBruteForceTests`, `WebAuthnMds3Tests`), observability contracts |
| `Sentinel.Tests.Security` | xUnit adversarial | Timing (`DpopTimingSideChannelTests`, `TimingAttackTests`), algorithm/downgrade (`AlgorithmResilienceTests`, `CompositeAuthDowngradeTests`), property-based FsCheck (`DpopAndRarPropertyTests`, `RarPropertyTests`, `PasswordStrengthPropertyTests`), fuzz-style protocol attacks (`ProtocolFuzzTests`), rate-limit bypass attempts, temporal boundary conditions, weak keys, chaos (`RedisResilienceTests`, `RedisResilienceChaosTests` with `ChaosSentinelApiFactory`), architecture rules (ArchUnitNET), AOT compatibility (`AotCompatibilityTests`), `TokenPoisoner` helper |
| `Sentinel.Contracts` | contract/schema | **OpenAPI**: endpoint availability, request/response schema compatibility, security schemes vs `Baselines/v1-baseline.json`; **Keycloak**: discovery document, JWKS key, token response, admin user, backchannel logout token — validated against JSON Schemas (`Schemas/*.schema.json`, JsonSchema.Net 9.4.0); **Postgres**: concurrency semantics, `ExecuteDelete` semantics, migration compatibility, unique constraints; **Redis**: JTI SET-NX semantics, nonce Lua script, TTL precision, key isolation, email-token store |
| `Sentinel.Tests.Acceptance` | **Reqnroll** BDD E2E | `FinanceTransfer.feature` (step-up challenge on acr2, in-bounds RAR transfer approved, out-of-bounds blocked 403 "Authorization Bounds Exceeded"), `SessionRevocation.feature`; self-managed Redis/Keycloak via Docker in CI |
| `Sentinel.FuzzTests` | **SharpFuzz** coverage-guided | Targets selectable at runtime (`dpop`, SD-JWT presenter path); seeds in `corpus/seed.txt`; driver `run-fuzzing.ps1` |
| `Sentinel.Benchmarks` | BenchmarkDotNet | `DpopValidatorBenchmark` ("DPoP Proof Cryptographic Validation"), `SdJwtPresenterBenchmark`, `PrivacyPreservingHasherBenchmark` |
| `Sentinel.Tests.Load` | adversarial host | `AdversarialTestHost` — the target for Schemathesis and Native AOT gates |
| `Sentinel.Tests.Shared` | fixtures | `SentinelApiFactory`, `RealKeycloakApiFactory`, `KeycloakDpopTokenClient`, `TestTokenIssuer`, `TestJwtBuilder`, `FakeTimeProvider`, cache adapters |
| `tests/load/**` | **k6 / xk6** | `sentinel-sre-core.js` (scenarios: spike → `SPIKE_MAX_RPS`, capacity ramp 2 000→12 000+ RPS in 2-min steps, soak `constant-arrival-rate`), `sentinel-sre-suite(-xk6).js`, `keycloak-token-load.js`, `chaos-load-test.js`, adversarial scripts under `Sentinel.LoadTests/k6-scripts/`; custom Go extension `xk6-dpop` (DPoP proof signing inside k6, with its own `dpop_test.go`); DPoP pool minting `mint-dpop-pool.mjs` + `test-pool.json` |
| `tests/chaos/**` | **LitmusChaos** | `redis-pod-kill.yaml` (PodChaos), `postgres-network-partition.yaml` (NetworkChaos), `dns-latency-keycloak.yaml` (DNSChaos), `cascade-failure.yaml` (Workflow composing PodChaos + NetworkChaos) |

The 496-test/8-suite/100% figure is a historical repository-reported snapshot. The seven-assembly VSTest batch run during this review returned exit 1 for every inner suite; record actual suite results before making a pass claim.

## 2. CI Pipeline — `security-pipeline.yml` ("Sentinel Core CI")

```mermaid
flowchart LR
    BS["build-scan<br/>Gates 1–10"] --> CG["contract-gate<br/>(Keycloak/Redis/Postgres/OpenAPI contracts)"]
    BS --> TS["test-suites<br/>matrix × 7 projects"]
    CG --> TS
    BS --> SF["schemathesis-fuzzing<br/>(v4.23.0 vs OPENAPI_3_1.yaml)"]
    BS --> AOT["native-aot-gate<br/>(AOT publish + endpoint sweep)"]
    CG --> OG["observability-gate<br/>(Layer-2 E2E)"]
    BS --> FP["fapi-local-preflight<br/>(PR run-fapi label; workflow_dispatch not declared)"]
    CG --> AE["acceptance-e2e<br/>(Reqnroll, FAPI + CAEP evidence)"]
    BS --> PU["publish-nuget<br/>(release/** branches or v* tags; 90d archive step inside job)"]
    TS --> PU
```

### Archify interactive view

- [Sentinel CI and release gates](diagrams/sentinel-release-gates.html)

This workflow view shows the documented push/PR triggers, conditional FAPI branch, job dependencies, and release-artifact paths in `security-pipeline.yml`. It is not a record of a passing CI run, release publication, conformance result, or Native AOT execution.

### 2.1 Gates inside `build-scan` (exact names from the workflow)

| Gate | Tool / command | Purpose |
|---|---|---|
| Gate 1 — Secret Scanning | `trufflesecurity/trufflehog@v3.95.9` | No credentials in history |
| Gate 2 — SAST | `semgrep/semgrep-action@v1` | Static analysis (repo carries targeted `nosemgrep` suppressions with justification comments, e.g. DPoP `ValidateLifetime=false`) |
| Gate 3 — NuGet Dependency Audit | `dotnet` restore audit | Vulnerable packages blocked (see SSH.NET CVE-2026-48798 pin) |
| Gate 4 — Build & Generate OpenAPI Contract | build `AdversarialTestHost`, run it, fetch live schema | Contract is generated from the running host, not hand-written |
| Gate 5 — OpenAPI Schema Drift Audit | `tests/infrastructure-openapi-audit.sh` (Node) | Diff vs committed baseline — breaking changes fail CI |
| Gate 6/7 — SBOM | `anchore/sbom-action@v0.17.9` → artifact `sentinel-sbom` (SPDX) | Supply-chain transparency for the repository scan; the release job separately creates a package SBOM |
| Gate 8 — IaC Security Scan | `bridgecrewio/checkov-action` | Terraform/K8s/Dockerfile policy (repo `.dockerignore`/Dockerfile annotations align) |
| Gate 9 — Deterministic NuGet Compilation & Package Verification | `dotnet build` + `dotnet pack` in `build-scan` | Deterministic package compilation and `.nupkg` verification; this is not a container image scan |
| Gate 10 — Cryptographic Lifecycle & Rotation Tests | `dotnet vstest` with `JwksRotation`, `MtlsCertificateCache`, and `AesGcmEncryptionService` filters (Integration + Unit) | Key/cert rotation regressions are release-blocking |

### 2.2 Test matrix job (`test-suites`)

Matrix over: Unit, Integration, Security, DPoP, Session, SSF, Concurrency projects. Notable steps: locked-mode restore; `generate-certs.sh` for Testcontainers fixtures; pre-pull of Testcontainers images; Playwright Chromium install for browser-mediated FAPI 2.0 E2E. For the Concurrency entry, the normal `Build` and `Test` steps are skipped; the workflow instead performs the Coyote IL-rewrite build and runs the rewritten DLL through VSTest.

### 2.3 Specialized gates

- **Schemathesis:** the workflow runs the command against the live host at `http://localhost:5000`; the command must retain that `--url` and the report path must match `artifacts/fuzz-results.xml`.
- **Native AOT:** the workflow invokes `tests/scripts/validate-native-aot.sh linux-x64`; Native AOT execution and success are not asserted by the documentation set.
- **Coyote:** the Concurrency matrix entry skips the ordinary Build/Test steps, then builds with `-p:RunCoyoteRewrite=true` and runs the rewritten DLL through VSTest; the proof is the matrix leg's replacement path, not a step that runs after the ordinary Concurrency suite.
- **publish-nuget** (release branches or `v*` tags): packages, package SBOM/SLSA provenance, publication, and a 90-day artifact archive **inside the same job**; archive is not a separate workflow job. The workflow view is not evidence that any publication ran.

### 2.4 Sibling gate workflows

| Workflow | Scope |
|---|---|
| `contract-validation.yml` | Standalone contract-test enforcement |
| `migration-gate.yml` | EF Core migration compatibility (paired with `Database/*` integration suites) |
| `chaos-gate.yml` | LitmusChaos experiments (`tests/scripts/chaos-provision.sh`, kind cluster) + fail-closed validation (`tests/scripts/validate-fail-closed.sh`) |
| `sre-load-gate.yml` / `sre-distributed-gate.yml` | k6 SRE suites incl. distributed k6-operator runs (`apply-sre-crd.sh`, CRDs in `infra/k8s/sre/`, summary metric extraction `sre-summary-metric.mjs`, soak validation `validate-sre-soak.sh`) |
| `dast-release-gate.yml` | ZAP + Nuclei stack with gate evaluation (`infra/dast/scripts/evaluate-gates.sh`) |
| `fapi-conformance-gate.yml` | FAPI 2.0 conformance pre-flight (`run-fapi-conformance.sh`, `infra/fapi-conformance/`) |
| `pentest-gate.yml` | Pentest readiness verification (`infra/staging/verify-pentest-readiness.sh`) |

Local pipeline replay: `tests/scripts/run-pipeline-locally.ps1`.

## 3. Mutation Testing Gate (Stryker.NET)

Five packages decide whether a request is accepted, and each has its own Stryker config with the same settings: test-runner **MTP**, `mutation-level: Advanced`, `coverage-analysis: perTestInIsolation` (with `off`, a full DPoP run reported mutants as killed that survive when tested on their own, so it showed 99.64% instead of 91%), target framework `net11.0`, reporters dots/html/cleartext/markdown, and **thresholds high 95 / low 90 / break 90** — a score below 90 fails. Mutators exclude logging/trace/exception-ctor/`WipeKey`/diagnostics methods and non-logic files (`*Extensions.cs`, `*Options.cs`, `GlobalUsings.cs`, `*.g.cs`, `*JsonContext.cs`).

| Package | Config | Run from | Score (2026-12-21, SDK 11.0.101) |
| --- | --- | --- | ---: |
| `Sentinel.DPoP` | `stryker-config.json` | `tests/Sentinel.Tests.DPoP/` | 97.86% |
| `Sentinel.Session` | `build/stryker/stryker-session.json` | `tests/Sentinel.Tests.Session/` | 100% |
| `Sentinel.SSF` | `build/stryker/stryker-ssf.json` | `tests/Sentinel.Tests.SSF/` | 99.09% |
| `Sentinel.SdJwt` | `build/stryker/stryker-sdjwt.json` | `tests/Sentinel.Tests.Unit/` (filter `SdJwt`) | 96.05% |
| `Sentinel.Rar` | `build/stryker/stryker-rar.json` | `tests/Sentinel.Tests.Unit/` (RAR and finance filter) | 98.02% |

`.github/workflows/mutation-gate.yml` runs all five on pull requests, pushes to `main` and release branches, and weekly. Always execute from inside the test project directory to avoid test-scope leaks:

```bash
dotnet tool restore
cd tests/Sentinel.Tests.DPoP/
dotnet stryker --config-file ../../stryker-config.json
```

`make mutation` runs all five. The SD-JWT and RAR configs set a `test-case-filter`, so Stryker runs only the matching tests of the shared unit project.

## 4. Coverage Policy (as documented by the repository)

`docs/CODE_COVERAGE_GUIDE.md`: compliance targets **>80% global line coverage and >90% on critical paths** (NIST SP 800-53 / FAPI 2.0 Advanced / FedRAMP High framing), collected locally with coverlet (`coverlet.collector` 10.0.1) + ReportGenerator, excluding generated artifacts. Coverage is enforced in CI: each suite uploads Cobertura reports and the `coverage` job in `security-pipeline.yml` runs `tests/scripts/coverage_gate.py reports --enforce`, which fails the build below 80% merged line coverage globally or below 90% on the critical files listed in that script.

## 5. Security-Test Methodology Highlights

- **Timing side channels**: `DpopTimingSideChannelTests` / `TimingAttackTests` statistically compare failure-path latencies (architecture doc records Welch's t-test with p > 0.05 acceptance); the mitigation under test is the 120 ms floor + 0–15 ms jitter ([03 §2.4](./03-SECURITY-AND-CRYPTOGRAPHY.md)).
- **Downgrade resistance**: `CompositeAuthDowngradeTests` + DAST nuclei templates assert DPoP-bound tokens cannot be replayed as Bearer, and proofs cannot be dropped.
- **Property-based**: FsCheck 3.3.3 properties over DPoP+RAR (`DpopAndRarPropertyTests`), RAR bounds (`RarPropertyTests`), password policy (`PasswordStrengthPropertyTests`).
- **Protocol fuzzing**: in-repo `ProtocolFuzzTests` (malformed JWT/DPoP/header structures), SharpFuzz harnesses for the DPoP validator and SD-JWT presenter, Schemathesis for HTTP-surface fuzzing.
- **Fail-closed chaos**: `RedisResilience*Tests` + Toxiproxy + LitmusChaos redis-pod-kill assert 503 (never pass-through) under store outage; `validate-fail-closed.sh` proves it at the container level.
- **Architecture fitness**: ArchUnitNET rules (`ArchitectureTests.cs`) enforce hexagonal dependency direction in CI.
- **AOT fitness**: `AotCompatibilityTests` + the native-aot gate ensure the reflection-free JSON discipline (`JsonSerializerIsReflectionEnabledByDefault=false`) holds.
- **Real-IdP E2E**: Playwright-driven PAR+PKCE+DPoP browser flows against real Keycloak (`RealParPkceDpopFlowTests`), WebAuthn AAL3 ceremonies (`WebAuthnAal3CeremonyTests`, `WebAuthnBruteForceTests`, `WebAuthnMds3Tests`), token exchange against real Keycloak.

## 6. Load & SRE Engineering

- **Scripts**: `sentinel-sre-core.js` defines three executors — spike (`ramping-arrival-rate` to `SPIKE_MAX_RPS`), capacity ramp (2 000 → 12 000+ RPS in 2-minute steps to `CAPACITY_MAX_RPS`), and soak (`constant-arrival-rate` at `SOAK_RPS` for `SOAK_DURATION`); per-replica rate division for distributed k6-operator runs; trend metrics such as `sentinel_dpop_gen_duration_ms`; threshold example `'latency < 100ms'`.
- **DPoP at load**: the custom `xk6-dpop` Go extension signs valid proofs inside k6 (`tests/load/xk6-dpop/dpop.go` + tests); pool pre-minting via `mint-dpop-pool.mjs` against Keycloak (`test-pool.json`).
- **CRDs**: `infra/k8s/sre/crd-capacity.yaml`, `crd-soak-48h.yaml`, `crd-spike-20k.yaml` (k6-operator distributed tests); applied by `apply-sre-crd.sh`; results summarized by `sre-summary-metric.mjs`; soak gate `validate-sre-soak.sh`.
- **Adversarial**: `Sentinel.LoadTests/k6-scripts/adversarial-stress-test.js`, `load-test-adversarial.js` (abuse-pattern traffic against the `AdversarialTestHost`).
- **Runbooks**: `docs/SRE_LOAD_TESTING_RUNBOOK.md`, `docs/DISTRIBUTED_CONCURRENCY_SPEC.md`.

## 7. DAST Program (black-box)

Stack and templates described in [06 §7](./06-DEPLOYMENT-AND-INFRASTRUCTURE.md). Gate semantics: `evaluate-gates.sh` aggregates ZAP alerts (after `alert-filters.json` triage) and Nuclei findings into a release verdict consumed by `dast-release-gate.yml`. The DPoP auth-proxy + ZAP script ensure the scanner presents *valid* sender-constrained requests, so 401s in the report indicate real defects rather than protocol incapability. Program docs: `docs/PENTEST_PROGRAM.md`, `docs/PENTEST_PROGRAM.md`, RoE `docs/PENTEST_ROE_SENTINEL.md`.

## 8. Quality Toolchain Summary

| Dimension | Tooling (pinned) |
|---|---|
| Unit/integration framework | xUnit v3 3.2.2, Microsoft.NET.Test.Sdk 18.8.1, FluentAssertions 8.10.0, Moq 4.20.72 |
| Containers in tests | Testcontainers 4.13.0 (Keycloak, PostgreSql, Redis, Toxiproxy) |
| Time control | `Microsoft.Extensions.TimeProvider.Testing` 10.8.0, in-repo `FakeTimeProvider` |
| BDD | Reqnroll 3.3.4 |
| Property-based | FsCheck 3.3.3 |
| Concurrency proof | Microsoft.Coyote 1.7.11 (1000-iteration CI run) |
| Fuzzing | SharpFuzz 2.3.0; Schemathesis 4.23.0 |
| Mutation | Stryker.NET (Advanced level; break 90 / low 90 / high 95) on DPoP, Session, SSF, SD-JWT and RAR; CI `mutation-gate.yml` |
| Benchmarks | BenchmarkDotNet 0.15.8 |
| Architecture | TngTech.ArchUnitNET 0.13.3 |
| Browser E2E | Microsoft.Playwright 1.52.0 |
| Coverage | coverlet.collector 10.0.1 + ReportGenerator; CI gate `tests/scripts/coverage_gate.py --enforce` (80% global, 90% critical files) |
| Load | k6 + xk6 (custom DPoP extension), k6-operator CRDs |
| Chaos | LitmusChaos (PodChaos/NetworkChaos/DNSChaos/Workflow), Toxiproxy |
| DAST | OWASP ZAP (automation plan + policies), Nuclei (10 templates) |
| Supply chain | TruffleHog, Semgrep, Checkov, Anchore SBOM (SPDX), package provenance attestations, locked-mode restores; the current `security-pipeline.yml` has no container-image scan or signing step |
