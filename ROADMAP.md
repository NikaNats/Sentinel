# Roadmap

This roadmap lists what is planned, not what is promised. Dates are left out on purpose while the project has one maintainer. Open an issue to discuss an item or propose another.

## Now: first public release

- Publish `1.0.0` to NuGet.org through the release workflow, with SPDX SBOM, provenance attestation and symbol packages.
- Turn on [package validation](https://learn.microsoft.com/dotnet/fundamentals/package-validation/overview) against the published `1.0.0` baseline, so later releases fail on unplanned breaking changes.
- Publish [preview packages](docs/nuget-adoption.md#preview-versions). The workflow is ready and publishes a preview from its tag only, after the three-replica demo passes on the signed packages. The `nuget-release` environment and keys are not set up.
- Apply for the [OpenSSF Best Practices](https://www.bestpractices.dev/) badge.

## Focus

Sentinel is the API-side half of a sender-constrained setup: proof validation, shared replay state, immediate session rejection and step-up enforcement. Identity providers such as Keycloak (DPoP issuance since 26.4) now cover token issuance and account management, so Sentinel does not wrap those. SD-JWT and RAR stay optional modules and are reviewed for upkeep cost once real users exist. Reassess if ASP.NET Core ships DPoP resource-server validation ([dotnet/aspnetcore#58016](https://github.com/dotnet/aspnetcore/issues/58016)).

## Next: wider adoption

- ~~Migration mode~~ done: `Sentinel:Migration:AllowUnboundBearer` accepts Bearer only for tokens without `cnf`, with a usage counter. See the [migration guide](docs/nuget-adoption.md#move-clients-in-stages-migration-mode).
- **Lead with sessions, not proofs.** DPoP proof validation is now offered by Microsoft, Duende and Auth0. Revoking a session on every replica at once, enforcing step-up per endpoint and receiving SSF/CAEP events are what the others do not ship, so the README, the package description and the demo should lead with them.

- Detect a missed logout and a Redis that came back empty, so that recovery stops depending on the operator. Today both are documented limits of the preview, with a manual operator recovery.
- Run the three-replica revocation demo on the release packages as a `publish-nuget` gate (`samples/demo/revocation.py ./artifacts/nuget`).
- Qualify hosted issuers end to end: Microsoft Entra ID, Auth0 and Okta. Keycloak and node-oidc-provider already run in CI.
- Evaluate `Microsoft.IdentityModel.Dpop` as the proof validator inside Sentinel, so that the project maintains only the pipeline, stores and session logic.
- End-to-end benchmarks over TLS with Redis, next to the in-process numbers in `docs/performance.md`.

## Later

- OpenID Foundation FAPI 2.0 conformance run for a reference deployment.
- An independent security assessment, with the report summary published.

## Not planned

- Acting as an identity provider. Sentinel validates tokens; issuing them stays with your identity provider.
- Bearer-only or RS256-only token profiles as a default. They can be configured, but the defaults stay sender-constrained.
