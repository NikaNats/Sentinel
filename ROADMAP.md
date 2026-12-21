# Roadmap

This roadmap lists what is planned, not what is promised. Dates are left out on purpose while the project has one maintainer. Open an issue to discuss an item or propose another.

## Now: first public release

- Publish `1.0.0` to NuGet.org through the release workflow, with SPDX SBOM, provenance attestation and symbol packages.
- Turn on [package validation](https://learn.microsoft.com/dotnet/fundamentals/package-validation/overview) against the published `1.0.0` baseline, so later releases fail on unplanned breaking changes.
- Publish the OpenSSF Scorecard result and apply for the [OpenSSF Best Practices](https://www.bestpractices.dev/) badge.

## Next: wider adoption

- Qualify more issuers end to end: Microsoft Entra ID, Auth0 and Okta, with the same checks as the Keycloak reference.
- A development profile that runs the quick start without Docker, while keeping production startup checks unchanged.
- End-to-end benchmarks through ASP.NET Core and Redis, next to the in-process numbers in `docs/performance.md`.
- Extend the mutation gate from DPoP, Session and SSF to SD-JWT and RAR.

## Later

- OpenID Foundation FAPI 2.0 conformance run for a reference deployment.
- An independent security assessment, with the report summary published.
- Implement or remove the MFA/TOTP endpoints that return 501 today (finding F-03).

## Not planned

- Acting as an identity provider. Sentinel validates tokens; issuing them stays with your identity provider.
- Bearer-only or RS256-only token profiles as a default. They can be configured, but the defaults stay sender-constrained.
