# Sentinel — notes for coding agents

Sentinel is a .NET 10 security/identity library suite (FAPI 2.0, DPoP, SD-JWT,
RAR, SSF, sessions) shipped as NuGet packages. Solution: `Sentinel.slnx`
(15 packable `src/` libraries, test suites under `tests/`, one sample app).

Trust order when sources conflict: `.github/workflows/*.yml`, `Makefile`,
`tests/scripts/run-pipeline-locally.ps1` > `Directory.*.props`, `global.json`
> prose in `README.md`/`docs/` (docs still show plain `dotnet test`; see below).

## Build

- SDK is pinned exactly (`global.json`: 10.0.302, `rollForward: disable`) —
  without that exact SDK, every `dotnet` command in the repo fails with
  "A compatible .NET SDK was not found".
- Release/CI builds treat warnings as errors (`Directory.Build.props`), so
  verify in Release, not Debug.
- Standard sequence (mirrors CI):

  ```powershell
  dotnet restore <project>.csproj --locked-mode
  dotnet build <project>.csproj -c Release --no-restore --nologo -p:SkipGetBuildVersion=true -p:NBGV_Disable=true
  ```

  The two `-p:` flags disable Nerdbank.GitVersioning in test builds; without
  them builds can fail on versioning. `tests/scripts/run-pipeline-locally.ps1`
  sets the same switches as env vars instead.
- Lint: `dotnet format Sentinel.slnx --verify-no-changes` (`make lint`).
- Packages are centrally managed (`Directory.Packages.props`) with lock files
  (`RestorePackagesWithLockFile`). Bump versions only there, then restore
  without `--locked-mode` to regenerate `packages.lock.json`.
- Restore runs NuGet vulnerability audit as errors in Release/CI. A NU1903
  failure (observed for transitive `Microsoft.Bcl.Cryptography` 10.0.2,
  GHSA-jhxf-6qff-p2jg) blocks runs that include restore before any test
  executes — an audit gate unrelated to the test runner; fix by pinning a
  patched version centrally, and reserve `-p:NuGetAudit=false` for local
  probes only.
- Serialization runs AOT-style repo-wide: `JsonSerializerIsReflectionEnabledByDefault=false`
  (`Directory.Build.props`). New serialized types (including anonymous
  `new { ... }` shapes) need a source-generated `JsonSerializerContext` entry
  in the module's `*JsonContext.cs`; unregistered types still compile but
  throw at runtime — `InvalidOperationException` ("Reflection-based
  serialization has been disabled…") via default options, or
  `NotSupportedException` (metadata not provided by the resolver) via context
  options missing the type. Exceptions: `Sentinel.Tests.Integration` and
  `Sentinel.Tests.Concurrency` override the switch to `true` (Playwright's
  reflection-based STJ; Coyote).
- Known DI bug: `AddSentinelCore` registers `IEncryptionService` ->
  `AesGcmEncryptionService`, but the `IEnvelopeEncryptionService` factory
  resolves the concrete `AesGcmEncryptionService`, which is never registered —
  resolving `IEnvelopeEncryptionService` throws `InvalidOperationException`
  ("No service for type … has been registered") while `IEncryptionService`
  resolves fine. Fix by registering the concrete type once and mapping both
  interfaces to that single instance.

## Test — read this first

Plain `dotnet test` is unreliable in this repo and exit 5 means **zero tests
ran** (runner problem, not a test failure):

- `global.json` forces the Microsoft.Testing.Platform runner. Exe-output
  test projects reference full xunit.v3 (brings `xunit.v3.mtp-v2` /
  Microsoft.Testing.Platform 2.4.0); behavior under MTP is
  invocation-dependent, not uniformly broken (verified on SDK 10.0.302):
  plain `--no-build` and `--filter` runs pass on Exe suites (Session 28/28,
  SSF 9/9, DPoP 35/35, Unit `AesGcmEncryptionService` 9/9, Contracts.OpenApi
  12/12), while `--logger trx` runs zero tests and exits 5, and the
  Coyote-rewritten binary under `--no-build` also exits 5 per CI.
- `Sentinel.Tests.Acceptance` is the exception: VSTest-only
  (`OutputType=Library`, `xunit.v3.core` with `ExcludeAssets=all` +
  Reqnroll.xUnit), so `dotnet test` refuses it on runner mismatch (exit 1,
  "All projects must use that test runner"), while `dotnet vstest` works.
- Inline CI notes are the authoritative record (commit `bd94ff9`):
  `security-pipeline.yml` Gate 10, contract-gate, test-suites, Coyote and
  acceptance steps; `contract-validation.yml` contract-tests step;
  `migration-gate.yml`; and five NOTE comments in
  `tests/scripts/run-pipeline-locally.ps1`. Their September claim that
  `--filter`/`--no-build` also run zero is partly stale after servicing —
  trust a fresh run's totals over the comments, but keep using vstest below.

Always build first, then run the DLL through VSTest (the CI/Makefile/ps1 pattern):

```powershell
# one suite
dotnet vstest tests/Sentinel.Tests.Unit/bin/Release/net10.0/Sentinel.Tests.Unit.dll --logger:"console;verbosity=detailed"
# one test class
dotnet vstest tests/Sentinel.Tests.Unit/bin/Release/net10.0/Sentinel.Tests.Unit.dll --TestCaseFilter:"FullyQualifiedName~AesGcmEncryptionService"
```

Done = vstest summary with `total > 0` and exit 0. Exit 5 = zero tests ran;
fix the invocation, not the `.csproj`, and not the tests.

- `make test` builds the solution and runs all nine suites via `dotnet vstest`.
- `tests/scripts/run-pipeline-locally.ps1` runs the full local pipeline
  (needs Docker + Git Bash; sets `SkipGetBuildVersion`/`NBGV_Disable` env vars).
- Concurrency suite: build with `-p:RunCoyoteRewrite=true` (IL-rewritten
  binary), then run that DLL via `dotnet vstest`.
- Container suites need Docker running first — check `docker info` before
  debugging anything else (`run-pipeline-locally.ps1` fail-fast checks it;
  Testcontainers fails cryptically otherwise) and set
  `TESTCONTAINERS_RYUK_DISABLED=true`. Images are pinned in code: Keycloak
  26.6.4, PostgreSQL 17-alpine (16-alpine in Shared's `SentinelApiFactory`
  and the observability factory), Redis 7.4-alpine. Vault 1.15 appears only
  in Integration's VaultSecret tests; Toxiproxy 2.11.0 only in Security's
  chaos factory. Playwright Chromium is Integration-only (Federation
  fixtures; the code self-heals via `install chromium`, CI installs it from
  the build's `playwright.ps1`).
- Acceptance does not use Testcontainers: its hooks shell out to
  `docker compose up -d redis keycloak` (host Redis 6379, Keycloak at
  https://localhost:8443).
- `infra/certs/*.crt|*.key` are generated, not tracked (only
  `generate-certs.sh` is in git). Run `bash infra/certs/generate-certs.sh`
  before the paths that mount/read them: the Contracts Keycloak suite,
  Integration's Federation fixtures, and Acceptance (compose mounts the
  certs). Shared's `RealKeycloakApiFactory` self-generates its certificate,
  and the Postgres/Redis/Toxiproxy suites need no certs. Note: the CI
  acceptance-e2e job has no generate-certs step — generate locally first.
- Pure suites (Unit, DPoP, Session, SSF, and most of Security) need no
  Docker; Security's chaos/Redis tests do.
- Mutation testing: `make mutation` (Stryker, `stryker-config.json`).
- Verified non-issues (do not chase reports of these as breaks): `WebAuthnAal3Fixture`
  exists at `tests/Sentinel.Tests.Integration/Integration/Federation/WebAuthnAal3Fixture.cs`
  and the Federation suites compile against it; the sample's top-level `Program`
  is public in the built `Sentinel.Sample.MinimalApi assembly`, so
  `WebApplicationFactory<Program>` factories in `Sentinel.Tests.Shared` compile.
  Build the project before believing a claimed reference break.

## Layout and entrypoints

- `src/` — libraries: `Sentinel.AspNetCore` (host/middleware/endpoints),
  `Sentinel.Application`/`Sentinel.Domain`, `Sentinel.Infrastructure`,
  `Sentinel.EntityFrameworkCore`, `Sentinel.Redis`, and protocol modules
  (`DPoP`, `SdJwt`, `Rar`, `SSF`, `Session`, `Keycloak`, `Providers.Vault`).
- `samples/Sentinel.Sample.MinimalApi` — sample host; Unit tests reference it.
  Its Dockerfile is the test-harness image in `make sec-scan`.
- `tests/Sentinel.Tests.Load/AdversarialTestHost.csproj` — host used to
  generate the OpenAPI contract (`/healthz`, `/openapi/v1.json` on :5000).
- `tests/Sentinel.Tests.Shared` — shared fixtures/helpers for the suites.
- `docs/` — the numbered series (`02-ARCHITECTURE.md` … `09-…`) is canonical;
  superseded unnumbered guides live in `docs/archive/` (do not cite them).
  Diagram HTML under `docs/diagrams/` is generated (gitignored); the
  committed sources are the `*.source.*.json` files.

## Generated artifacts — keep in sync

- OpenAPI: after changing `docs/OPENAPI_3_1.yaml`, regenerate the contract
  baseline: `python scripts/generate_openapi_baseline.py` must reproduce
  `tests/Sentinel.Contracts/OpenApi/Baselines/v1-baseline.json` byte-for-byte
  (CI Gate in `contract-validation.yml` fails on drift). `docs/generated_openapi.json`
  is CI-generated from the test host.
- Acceptance: edit `tests/Sentinel.Tests.Acceptance/Features/*.feature`;
  the sibling `*.feature.cs` files are Reqnroll-generated.
- `packages.lock.json` files: regenerate via restore (see Build).

## Packaging and signing

- `publish-nuget` job hard-asserts exactly 15 packages
  (`.github/workflows/security-pipeline.yml`). Adding/removing a packable
  `src/` project requires updating that count and the release flow.
- Strong-naming is opt-in (`-p:SignSentinelRelease=true`, release jobs only,
  key from `SENTINEL_SNK_BASE64` secret). Test assemblies use unsigned
  `InternalsVisibleTo`; signed builds omit them (`CS1726` public-key rule in
  `Directory.Build.props`). Keep the private key out of the repo;
  `Sentinel.public.snk` is the only key file tracked. The central IVT list in
  `Directory.Build.props` covers the suite projects but omits
  `Sentinel.Tests.Shared`, `Sentinel.Tests.Acceptance` and `Sentinel.Contracts` —
  add the assembly name there before using `src/` internals from those projects.

## Known quirks (verified, not breaks to chase)

- EdDSA DPoP is allowed by `DpopProofValidator` (allow-list + `OKP -> EdDSA`
  mapping) but `DpopThumbprintComputer` has no OKP branch (EC/RSA/ML-DSA
  only), so EdDSA proofs pass signature checks and fail thumbprinting with
  `unsupported_key_type` (tracked as F-02 in
  `docs/09-COMPLIANCE-AND-TRACEABILITY.md`).
- `tests/Sentinel.Tests.Unit/Sentinel.Tests.Unit.csproj` references
  `Sentinel.EntityFrameworkCore.csproj` twice — harmless duplication, builds
  fine; deduplicate when next editing that file.
- The sample calls the parameterless `AddApplicationLayer()` overload
  (`samples/Sentinel.Sample.MinimalApi/Program.cs`), which intentionally
  skips configuration binding — `SecurityLevelOptions`/`AcrRankingOptions`
  stay at defaults there, unlike the sibling registrations that pass
  `builder.Configuration`.

## Existing agent configs (pointers, not source of truth)

- `.codex/AGENTS.md` + `.codex/config.toml` — Codex baseline (explorer/
  reviewer/docs-researcher agents; credentials belong in `~/.codex/`, never
  in the repo). Tool-schema diet (2026-12-14): `multi_agent = false` and all
  six MCP servers commented out in the repo config — local search is
  codegraph + rg; uncomment a server only when a task needs it. (The global
  `~/.codex/config.toml` likewise has the coding-irrelevant plugins
  disabled; backup at `~/.codex/config.toml.bak-20261214-pre-diet`.)
- `.agents/skills/Sentinel/SKILL.md` is the canonical repo skill;
  `.claude/skills/Sentinel/SKILL.md` is a pointer stub (they were exact
  duplicates with stale "Framework: Unknown" text and nonexistent slash
  commands until the 2026-12-13 cleanup). Same for
  `.claude/homunculus/instincts/inherited/Sentinel-instincts.yaml`: curated
  the same day — JS-template rules contradicting `.editorconfig` (camelCase
  functions, SCREAMING_SNAKE_CASE constants, relative imports, named
  exports) removed. ECC regeneration overwrites all of these — re-check
  after running ecc-tools, and prefer this file + workflows over generated
  material.
