# Changelog

All notable changes to the `NikaNats.Sentinel.*` packages. Versions follow [SemVer](https://semver.org/);
the version is set in `version.json` (Nerdbank.GitVersioning) and must be bumped before each release.

## [Unreleased]

## [1.0.0-preview.1] - not yet published

The first public release. It includes these entries and everything under 1.0.0 below.

### Release
- Preview packages are strong-named but not author-signed. NuGet.org adds its repository signature. Stable releases still require an author signature.
- `publish-nuget` runs the three-replica revocation demo (100 trials per profile) on the packages to be published before anything is published, and keeps its results for 90 days.
- The NuGet README of `NikaNats.Sentinel.AspNetCore` lists the preview's known recovery limits: a logout missed while every receiver is down, Redis returning empty, and the Redis persistence setting that revocation state needs. Neither recovery is automatic.
- The preview procedure now says that a preview publishes only from its `v1.0.0-preview.N` tag, and tests pin that a release branch refuses preview packages and that NuGet.org is tag-only.
- `version.json` is `1.0.0-preview.1`. `docs/releasing-preview.md` lists what was verified locally and what the account owner must set up before the first publication.

### Added
- Docs: measured recovery for a stopped replica, all receivers down, a hard Redis kill and an empty Redis, with the operator recovery through `ISubjectRevocationStore`. The demo covers each case, including 20 hard Redis kills.
- The back-channel logout receiver logs a short hash of the session or user id it handled.
- Docs state what logout promises, with the demo's measured table: ending one session and the user's "logout user" are separate capabilities, and "logout user" with Keycloak's **Backchannel logout session required** on is not supported: Keycloak sends one logout for the user's sessions, so one of two sessions stayed valid in 100 of 100 trials. Ending each session by id works.
- The revocation demo now fails when a supported profile fails, a result file is missing or a profile is incomplete, and it writes a status table.
- Docs: what happens to a missed logout event, a stopped receiver and a Redis crash, measured in the three-replica demo. Revocation state needs Redis persistence (`appendonly yes`, `appendfsync always` in the demo).
- `Sentinel:Logout:Audience` sets the audience that back-channel logout tokens must carry, for hosts where the client that holds the session differs from `Sentinel:Audience`. It does not widen the audiences accepted for access tokens.
- `MapSentinelBackchannelLogout()` maps only the back-channel logout receiver. `AddSentinel()` now registers the logout-token validator and the session-blacklist bridge it needs; before, a quick-start host had no working receiver.
- The README now leads with session protection for Keycloak-backed APIs.
- `AddSentinel` stops startup with `SNT010` when the application already has an authentication scheme named `Bearer`, with `SNT011` when it sets its own default scheme, and with `SNT012` when it sets its own default or fallback policy (`Sentinel:AllowPolicyOverride=true` allows that). Hosts that did either before started, and now stop. The consumer guide has a new section on adding Sentinel to an existing application.
- Migration mode, off by default: `Sentinel:Migration:AllowUnboundBearer=true` accepts `Authorization: Bearer` for tokens that carry no `cnf` claim, so a Bearer API can move clients to DPoP in stages. Tokens with a `cnf` claim are always refused as Bearer. Each accepted request increments the `auth.bearer.unbound_accepted` counter; switch the mode off when it stays at zero. New startup code SNT009.
- SSF receiver: standard subjects (`sub_id`, RFC 9493), RISC account events, stream verification, `ISsfEventHandler` for other event types and `ISsfSubjectResolver` for subjects such as an email address.
- `SsfStreamClient` registers and manages the stream at an SSF 1.0 transmitter. `MapSentinelSsfReceiver()` maps only the SSF endpoint.
- `AddSentinelSsfTokenValidation(SsfTokenValidationOptions)`: transmitter metadata (`/.well-known/ssf-configuration`) and opt-in RS256 for SETs.
- CI runs the OpenID Foundation's SSF and CAEP receiver plans.
- CI sends the same DPoP proofs to three replicas at once and checks that each is accepted exactly once.
- All packages now target .NET 10 (LTS) as well as .NET 11.
- `samples/Sentinel.Sample.LocalDemo`: shows the DPoP checks with one `dotnet run`, without Docker, Redis or an identity provider.
- CI signs in at node-oidc-provider and calls the unmodified quick start, as the second tested issuer after Keycloak.
- Benchmarks against `Microsoft.IdentityModel.Dpop`, for the validator and for a whole ASP.NET Core request. `docs/why-sentinel.md` explains when Microsoft's validator is enough.
- CodeQL analysis. CI base images and Python tools are pinned by hash and updated by Dependabot.
- `docs/why-sentinel.md`: the RFC 9449 checks Sentinel performs, alternatives, when not to use Sentinel and how to remove it.
- `GOVERNANCE.md` and `ROADMAP.md`.
- `docs/performance.md` with BenchmarkDotNet results, including a signature-only baseline for DPoP validation.
- Mutation testing gate in CI for `Sentinel.DPoP`, `Sentinel.Session`, `Sentinel.SSF`, `Sentinel.SdJwt` and `Sentinel.Rar` (break threshold 90%), with new boundary tests for SD-JWT key binding and RAR matching.
- OpenSSF Scorecard results are published, with a README badge.
- Startup error codes SNT001–SNT008 documented in the consumer guide's troubleshooting section.
- Package metadata: copyright, release-notes link and `EnablePackageValidation` for all packages; DPoP/FAPI tags and a clearer description for `NikaNats.Sentinel.AspNetCore`.
- The release workflow accepts `-preview.N` versions from a tag with the same suffix, without the penetration test, FAPI, DAST and load evidence. Package READMEs and `SECURITY.md` say so. Stable releases need every check they needed before.

### Removed
- Identity-provider administration that Keycloak already offers: `POST /auth/token-exchange`, `POST /auth/change-password`, `DELETE /auth/account`, the social federation configurator (`AddSocialFederation`, `SocialFederationOptions`), `IIdentityProvider`, `IIdentityRegistry`, `IIdentityFederationProvider`, `IUserProfileManager`, `ITokenExchangeService`, `IPasswordStrengthValidator` with `PasswordPolicyOptions`, and `IAuthRevocationService.DeleteAccountAsync`. Use Keycloak's standard token exchange, Account API and Admin API. Nothing was published to NuGet, so this is not a breaking change for released versions.

### Changed
- Documented that parallel requests with one DPoP proof key compete for one single-use nonce and may receive `use_dpop_nonce` more than once; the guidance is in `docs/nuget-adoption.md`. Nonce behavior is unchanged.
- A back-channel logout that names only a subject revokes the tokens issued before the logout token's `iat`, not before the time the request arrived, so a repeated delivery cannot revoke a session that started after the logout.
- `POST {prefix}/auth/backchannel-logout` answers 400 for a logout token that fails validation and for a logout that failed unexpectedly, as OIDC Back-Channel Logout 1.0 section 2.8 requires. It used to answer 200, which made a failed revocation look like a success to the identity provider. A revocation-store outage still answers 503.
- Documentation, comments and tests cite OpenID Connect Back-Channel Logout 1.0 instead of RFC 9413, which covers a different subject.
- SD-JWT key binding no longer lists EdDSA or OKP holder keys as accepted. They could never verify, because the token handler has no OKP key support; such presentations are now rejected with a clear message instead of a signature failure.
- Benchmarks run in-process, so they work on .NET 11 (BenchmarkDotNet 0.15.8 could not build an out-of-process project for `net11.0`); the SD-JWT benchmark no longer crashes in setup.
- Documentation now states the .NET 11 baseline (SDK 11.0.101) throughout. The system overview moved to `docs/01-SYSTEM-OVERVIEW.md`.
- The mutation gate runs tests in isolation. It had overstated the DPoP score (99.6% reported, 91% real). New tests assert exact RFC 7638 thumbprints and bring the real score to 97.9%.
- The OpenAPI baseline check now fails when the baseline is out of date. Before, it only printed an error.
- Findings F-04, F-05 and F-08 are recorded as resolved; coverage is enforced in CI.

### Security
- **SSF events with a standard `sub_id` subject are now applied.** Before, the receiver answered 202 but revoked nothing, because it read only `sid` and `sub`. An event whose subject cannot be mapped is now logged as an error.
- Logout-all, change password, account deletion and SSF subject revocation no longer log the user out at Keycloak
  when the session list cannot be read; the operation fails so it can be retried, instead of leaving the access
  tokens of unlisted sessions valid. New `IAuthRevocationService.TryGetActiveSessionsAsync` (null = unknown).
- Back-channel logout tokens that carry `sub` without `sid` now revoke every token of that user issued up to the
  logout (new `ISubjectRevocationStore`, Redis and EF Core implementations). Tokens from a later login keep working.
- Session blacklist writes that hit an existing row now fail the revocation when the row cannot be confirmed or
  extended, instead of reporting success (EF and hybrid stores).
- `PrivacyPreservingHasher` never hashes with a built-in all-zero key: a missing, short or all-zero pepper throws,
  and logs/telemetry fall back to placeholders. Peppers longer than 32 bytes are accepted at startup and refresh.
- UMA permission checks deny resource ids and scopes containing `#` or `,`.
- SD-JWT key binding tokens must be typed `kb+jwt`, use an asymmetric algorithm and a public holder key; `exp` is
  no longer required in the KB-JWT. SSF SETs must be typed `secevent+jwt`.
- Keycloak admin calls retry once with a fresh admin token after a 401.
- EF blacklist, private-CA TLS validation and mTLS certificate cache hardening.

### Changed (behavior)
- The SSF endpoint answers a rejected SET with the RFC 8935 body `{"err","description"}` as `application/json` instead of a problem document, and a repeated SET with 202 instead of 400. It also accepts the shared secret as `Authorization: Bearer`, which is what transmitters send.
- `ISsfReplayCache.BeginAsync` returns `ISsfReplayCache.Completed` for a SET that was already processed; `null` now means expired or conflicting.
- `ILogoutTokenValidator.ValidateAsync` returns `LogoutTokenClaims` (sid and/or sub);
  `ValidateAndExtractSessionIdAsync` remains as a default interface method.
- New EF Core migration `AddSubjectRevocation` (`security_cache.subject_revocation`). Apply it before deploying.
- EF Core migrations on PostgreSQL now hold one advisory lock for the whole run, so several instances migrating at once no longer apply the same migration twice when more than one is pending.
- Back-channel logout without `sid` returns 400 when no `ISubjectRevocationStore` is registered, and 503 when the
  store is unavailable, so the identity provider retries.

## [1.0.0] - 2026-10-20 (prepared, not published)

This version was never tagged or published to NuGet.org. Its entries ship with the first public release, 1.0.0-preview.1.

### Added
- `AddSentinelJwtBearer(authority, audience, configure)` and `SentinelJwtBearerEvents.Create()`: strict JwtBearer
  defaults (exact issuer/audience, zero clock skew, PS256/ES256, HTTPS metadata) plus DPoP-scheme token
  extraction, `TokenValidationService` checks, sanitized RFC 9457 401 responses and JWKS kid-miss telemetry.
- `AddSentinelHostBridges()`: library-provided adapters between the `Security.Abstractions` and `Application`
  ports, so hosts no longer hand-write them.
- `AddSentinelSsfTokenValidation(issuer, audience)`: JWKS-backed SET validator (exact issuer/audience, PS256/ES256,
  generic errors). Previously every host had to write its own.
- `Ssf` options are bound by `AddSentinelAspNetCore()` and validated at startup.
- NuGet package README and icon.

### Changed (behavior)
- **SSF receiver is opt-in:** `Ssf:Enabled` now defaults to `false` (was `true`). Set it explicitly, and set
  `RequireAuthToken`/`AuthToken`. Startup fails if auth is required but no token is configured.
- The SSF endpoint returns 404 when disabled even if the SSF processing services are not registered (was 500).
- Options classes use `set` instead of `init`, so the Native AOT configuration binder populates them.
- **One Keycloak section:** `AddKeycloak`, `AddKeycloakIntegration` and `AddInfrastructureLayer` all bind
  `KeycloakOptions` from `Keycloak`. `AddKeycloakIntegration` previously read `Keycloak` *under the section it was
  passed* (so `GetSection("Sentinel:Keycloak")` bound nothing). `Sentinel:Keycloak` is now a deprecated fallback
  that fills only keys unset under `Keycloak`.
- `AddSecurityTelemetry()` no longer adds a Prometheus exporter; exporters are host-owned (OTLP shown in the
  package README).

### Removed
- `OpenTelemetry.Exporter.Prometheus.AspNetCore` dependency of `Sentinel.Security.Diagnostics` (prerelease-only,
  NU5104), which forced a prerelease package on every consumer. Hosts that want `/metrics` add it themselves.
  NU5104 is an error again for all packages.
- The public, empty `Sentinel.AspNetCore.Program` class (a test-only stub).

### Security
- SSF receiver: non-object JSON, non-string `set` values and bodies over 64 KiB now return 400 instead of a 5xx
  or an unbounded read.
- SSF revocation fails closed: an identity-provider revocation reported as failed is no longer acknowledged (202).
- Change-password and delete-account no longer report success when revoking other sessions fails.
- `POST /auth/refresh` no longer returns 200 with an empty `access_token`.
- 401 challenges no longer echo token-validator exception text to clients.
- Idempotency: an endpoint exception releases the lock (also on client abort) instead of blocking retries with
  409 until the 5-minute TTL.
- TLS certificate hot reload works: the file watcher was never enabled. It now watches the certificate
  directory, including Kubernetes symlink swaps, with a thread-safe debounce.
- Raw JTIs, DPoP thumbprints, session IDs and subjects removed from Redis, EF Core, session and Keycloak logs.
