# Governance

## Maintainers

| Maintainer | Areas | Since |
| --- | --- | --- |
| [@NikaNats](https://github.com/NikaNats) | All packages, releases, security response | 2026 |

Sentinel currently has one maintainer. Treat that as a risk when you adopt it, and see [continuity](#continuity) below.

## How decisions are made

- Day-to-day changes are decided in pull requests. Every change to `main` goes through a pull request with passing CI.
- Changes to token validation, proof validation, replay protection, sessions, cryptography, the public API or default settings start with an issue, as [CONTRIBUTING.md](CONTRIBUTING.md) describes. The issue records the decision and its reasons.
- Breaking changes follow [Semantic Versioning](https://semver.org/) and are listed in the [changelog](CHANGELOG.md) with a migration note.

## Becoming a maintainer

A contributor who has landed several reviewed changes and helped review or triage others can be invited by the existing maintainers. New maintainers get write access first and release rights after they have taken part in at least one release. The goal is at least two maintainers with release rights.

## Releases and security

Releases are built, attested and published only by the [release workflow](.github/workflows/security-pipeline.yml), never from a workstation. Vulnerabilities are handled privately as described in the [security policy](SECURITY.md).

## Continuity

If the project stops being maintained, the maintainers will say so at the top of the README and mark the packages as deprecated on NuGet, pointing to an alternative where one exists. The code stays available under the Apache 2.0 license, so anyone can fork it. The [exit strategy](docs/why-sentinel.md#exit-strategy) explains how to remove Sentinel from an API.
