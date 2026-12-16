# Sentinel Documentation Index

[Install the NuGet packages and migrate an existing API](nuget-adoption.md)

> **Document ID**: DOC-0001
> **Code Baseline**: .NET 10.0 (SDK 10.0.302)
> **Architecture**: Modular security platform with decoupled Hexagonal (Ports & Adapters) integration surface

This folder is the documentation suite for Sentinel's runtime behavior,
cryptographic security controls, integration contracts, and SRE operations.
It describes a FAPI 2.0-oriented design, not an external conformance result;
conformance status and production promotion require separate evidence.

The **canonical suite is the numbered series** (`02-…` … `09-…` below).
Unnumbered topic documents that have no numbered counterpart remain active
and are listed after it. Superseded predecessors of numbered documents live
in [`archive/`](archive/) for traceability — do not cite them as current
guidance. The code is the single source of truth where any document here
disagrees with it (see Governance).

---

## Canonical suite (numbered)

| # | Document | Audience | Contents |
|---|----------|----------|----------|
| 01 | **System Overview (not present in this checkout)** | All | The index entry is retained for suite completeness; this repository snapshot has no `01-SYSTEM-OVERVIEW.md` file, so do not treat the link as available evidence. |
| 02 | [Architecture](./02-ARCHITECTURE.md) | Architects, Engineers | Hexagonal module topology, request pipeline, middleware ordering, composition root, fail-closed design principles, architectural invariants |
| 03 | [Security & Cryptography](./03-SECURITY-AND-CRYPTOGRAPHY.md) | Security, Auditors | DPoP validation state machine, ML-DSA (FIPS 204) PQC path, mTLS binding (RFC 8705), AES-256-GCM envelope encryption, key-ring rotation, timing-attack mitigations, algorithm governance |
| 04 | [API Reference](./04-API-REFERENCE.md) | Client Developers | Endpoint catalog, status-code matrix, RFC 7807 error type URIs, `WWW-Authenticate` challenge grammar, DPoP client integration walkthrough, SSF/backchannel-logout/token-exchange contracts, idempotency & rate-limit semantics |
| 05 | [Configuration Reference](./05-CONFIGURATION-REFERENCE.md) | Developers, DevOps | Every configuration section with defaults, validation ranges, startup validators, environment-variable mapping, production guardrails |
| 06 | [Deployment & Infrastructure](./06-DEPLOYMENT-AND-INFRASTRUCTURE.md) | Security, Platform | Container build, docker-compose stack, Kubernetes manifests, Helm chart, Keycloak realm & FAPI 2.0 enforcement, Vault, observability stack |
| 07 | [Testing & Quality Assurance](./07-TESTING-AND-QUALITY-ASSURANCE.md) | QA, Engineers | Test suite taxonomy, CI gate graph, contract/schema-drift testing, security testing (timing, property-based, fuzz, mutation), chaos & load engineering, DAST program |
| 08 | [Operations Runbook](./08-OPERATIONS-RUNBOOK.md) | SRE, SOC, On-Call | Metrics catalog, log event-ID catalog, alert rules, fail-closed operator procedures, key-rotation runbook, troubleshooting decision trees |
| 09 | [Compliance & Traceability](./09-COMPLIANCE-AND-TRACEABILITY.md) | Compliance, Auditors | Standards traceability matrix (RFC 9449/8705/7638/9396/8936, FAPI 2.0, NIST SP 800-63B, FIPS 204, NIST SP 800-57), supply-chain integrity (SLSA controls), audit findings register |

### How to read this suite

- **New engineer onboarding**: 01 → 02 → 05 → 04.
- **Security audit / penetration-test preparation**: 03 → 09 → 07 → 08.
- **Platform / SRE onboarding**: 06 → 08 → 05.
- **Client integration (no SDK)**: 04 (wire formats and the end-to-end DPoP
  dance) → 05 (DPoP algorithm configuration that your proofs must satisfy).

---

## Topic documents (unnumbered, still active)

| File | Audience | Purpose | Status |
|---|---|---|---|
| **[KEYCLOAK_FAPI_ENFORCEMENT.md](KEYCLOAK_FAPI_ENFORCEMENT.md)** | IAM Operators, Platform Engineers | Keycloak 26.6.4 realm policy structure, 26.x executor IDs, DPoP runtime support, and documented enforcement gaps. | Documentation baseline |
| **[CONTAINER_BUILD_READINESS.md](CONTAINER_BUILD_READINESS.md)** | DevOps, SRE | Multi-stage, rootless, and hardened Docker container build procedures. | Documentation baseline |
| **[DISTRIBUTED_CONCURRENCY_SPEC.md](DISTRIBUTED_CONCURRENCY_SPEC.md)** | Architects, SRE | Distributed state atomicity, TOCTOU mitigation, Coyote & Chaos Mesh verification. | APPROVED |
| **[OIDF_FAPI_CONFORMANCE_RUNBOOK.md](OIDF_FAPI_CONFORMANCE_RUNBOOK.md)** | DevOps, Architects, Security | OIDF FAPI 2.0 conformance gate: network topology, Keycloak hardening, suite API integration, evidence custody, failure triage. | ACTIVE |
| **[PENTEST_PROGRAM.md](PENTEST_PROGRAM.md)** | Security Auditors, Release Managers, SOC | Independent penetration test program: mandated attack scenarios, CVSS SLAs, findings JSON schema, evidence chain, release gate. | ACTIVE |
| **[PENTEST_ROE_SENTINEL.md](PENTEST_ROE_SENTINEL.md)** | Engagement Parties | Sentinel-specific signed Rules of Engagement (tailors PENTEST_ROE_TEMPLATE.md). | ACTIVE |
| **[PENTEST_ROE_TEMPLATE.md](PENTEST_ROE_TEMPLATE.md)** | Engagement Parties | Blank Rules of Engagement template for pen-test engagements. | ACTIVE |
| **[SRE_LOAD_TESTING_RUNBOOK.md](SRE_LOAD_TESTING_RUNBOOK.md)** | SRE, On-Call Operators | Production-scale load testing: distributed k6-operator topology, xk6-DPoP signer, scenarios, metric reference, remediation triage. | ACTIVE |
| **[CRYPTO_LIFECYCLE_RUNBOOK.md](CRYPTO_LIFECYCLE_RUNBOOK.md)** | Crypto Operators, SRE | JWKS rotation, TLS reload boundaries, mTLS cache, envelope re-wrap, metrics, alerting. | Active |
| **[LIVING_THREAT_MODEL.md](LIVING_THREAT_MODEL.md)** | Security Engineers, SOC | Threat inventory (STRIDE/DREAD), mitigations, and residual risks. | Active |
| **[OPENAPI_3_1.yaml](OPENAPI_3_1.yaml)** | API Consumers, Gateway | Machine-readable API contracts and schemas for gateway routing. | Active |
| **[SDK_LESS_INTEGRATION_GUIDE.md](SDK_LESS_INTEGRATION_GUIDE.md)** | API Consumers | Handshake protocols, Nonce challenge-response, and raw HTTP examples. | Active |
| **[KUBERNETES_SECRET_MANAGEMENT_STRATEGY.md](KUBERNETES_SECRET_MANAGEMENT_STRATEGY.md)** | Platform Engineers | Kubernetes secret management strategy for the installed charts/manifests. | Active |
| **[CODE_COVERAGE_GUIDE.md](CODE_COVERAGE_GUIDE.md)** | Developers, QA | Coverage collection and reporting for the test suites. | Active |
| **[MLDSA_AUDIT_CHECKLIST.md](MLDSA_AUDIT_CHECKLIST.md)** | Security Auditors | ML-DSA (FIPS 204) audit checklist. | Active |
| **[OTEL_DOTNET_INTEGRATION_SNIPPET.md](OTEL_DOTNET_INTEGRATION_SNIPPET.md)** | Developers | OpenTelemetry .NET integration snippet for hosts. | Active |
| **`runbooks/auth-token-issuance.md`** | IAM Operators | Token issuance, trust-chain validation, and key-rotation playbooks. | Active |

Interactive [Archify documentation diagrams](diagrams/README.md) are the
visual companion to the architecture, request lifecycle, and security
data-flow sections. The committed artifacts are the documented sources
(`diagrams/*.source.*.json`); the generated HTML is **not** committed
(gitignored) and is regenerated locally from those sources on demand.

---

## Archive (superseded — do not cite as current guidance)

`archive/` retains historical artifacts for end-to-end traceability:

| Archived file | Superseded by |
|---|---|
| `archive/ARCHITECTURE.md` | [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) |
| `archive/BUILD_CONFIGURATION_GUIDE.md` | [05-CONFIGURATION-REFERENCE.md](./05-CONFIGURATION-REFERENCE.md) |
| `archive/COMPLIANCE_AUDIT_MATRIX.md` | [09-COMPLIANCE-AND-TRACEABILITY.md](./09-COMPLIANCE-AND-TRACEABILITY.md) |
| `archive/SRE_SOC_RUNBOOKS.md` | [08-OPERATIONS-RUNBOOK.md](./08-OPERATIONS-RUNBOOK.md) |
| `archive/DAST_AND_PENTEST_PROGRAM.md` | [PENTEST_PROGRAM.md](./PENTEST_PROGRAM.md) |
| `archive/DOCUMENTATION_UPDATE_SUMMARY.md`, `archive/GATE_5_*.md`, `archive/SAMPLE_IMPLEMENTATION_COMPLETE.md` | historical delivery/audit artifacts |

---

## Scope Definition

Sentinel consists of reusable, stateless security modules under `src/` and a reference host under `samples/`:

- **Core Modules (Ports):** `Sentinel.Security.Abstractions`, `Sentinel.DPoP`, `Sentinel.Session`, `Sentinel.SSF`, `Sentinel.SdJwt`, `Sentinel.Rar`, `Sentinel.Security.Diagnostics`
- **Integration Modules (Adapters):** `Sentinel.Redis` (optional), `Sentinel.Keycloak`, `Sentinel.EntityFrameworkCore` (optional), `Sentinel.Infrastructure`
- **Host Integration Layer (Glue):** `Sentinel.AspNetCore`
- **Reference Host (Composition Root):** `samples/Sentinel.Sample.MinimalApi`
- **Verification & Test Suites:** `Sentinel.Tests.Unit`, `Sentinel.Tests.Integration`, `Sentinel.Tests.Security`, `Sentinel.Tests.Acceptance` (Reqnroll E2E)

---

## Governance

| Rule | Implementation |
|------|----------------|
| Single source of truth | The code. Where this suite and the archived documents disagree, the code wins; known divergences are logged in §4 of [09-COMPLIANCE-AND-TRACEABILITY.md](./09-COMPLIANCE-AND-TRACEABILITY.md). |
| Traceability | Each document cites repository-relative file paths for every non-obvious claim. |
| Contract drift control | `docs/OPENAPI_3_1.yaml` is regenerated and diffed in CI ("Gate 5 — OpenAPI Schema Drift Audit", `.github/workflows/security-pipeline.yml`); API documentation changes must land with contract regeneration. |
| Versioning | Nerdbank.GitVersioning, base version `1.0.0`, `assemblyVersion.precision: major`, public releases cut from `main`/`release/*` (`version.json`). |

Documentation quality rules (same rigor as production code):

1. **Code Accuracy:** statements must map to current source code, not intended future behavior.
2. **Operationally Actionable:** include copy-pasteable commands and triage steps, not just design theory.
3. **Transparency on Risks:** be explicit about trade-offs, security bounds, and residual risks.
4. **Traceability:** maintain exact cross-referencing between specifications, compliance documents, and execution tests.
5. **Clean History:** keep obsolete materials strictly in `archive/` (see Archive above).

### Snapshot caveats (disclosed, not guessed)

1. Historical test-count figures in older documents are repository-reported
   snapshots; record actual suite results before making a pass claim.
2. For executable truth (build/test commands, CI behavior), trust
   `.github/workflows/`, `Makefile`, and `tests/scripts/run-pipeline-locally.ps1`
   over prose in this folder — several archived guides predate the current
   `dotnet vstest` invocation pattern.

---

## Release Maintenance Checklist

When shipping a new release, the releasing engineer **must** verify and update at minimum:

- [ ] **02-ARCHITECTURE.md** (pipeline or module adjustments)
- [ ] **OPENAPI_3_1.yaml** (route or schema changes)
- [ ] **09-COMPLIANCE-AND-TRACEABILITY.md** (control statuses and code evidence paths)
- [ ] **LIVING_THREAT_MODEL.md** (new threats, mitigations, or changed risk scores)
- [ ] **CONTAINER_BUILD_READINESS.md** (container packaging, base image updates, and security scans)
- [ ] **Acceptance & E2E Suite (Reqnroll)** successfully validated against live running host
