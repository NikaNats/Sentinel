# Release a preview (1.0.0-preview.N)

This is the procedure for publishing a `-preview.N` version with the existing release workflow (`security-pipeline.yml`, job `publish-nuget`). It adds no new process. A preview needs the `chaos-gate`, `contract-validation` and `migration-gate` workflows to have passed; the pen-test, FAPI, DAST and load evidence is not required (see `tests/scripts/release_gates.py`). The package READMEs say so.

## Verified locally (2026-12-23, commit before the version bump PR)

- All 15 projects pack at `1.0.0-preview.1` with `PublicRelease=true`, plus the template package.
- `tests/scripts/release_packages.py` accepts the feed for `refs/tags/v1.0.0-preview.1` (15 packages, `net10.0` and `net11.0` assemblies, preview notice in every README). Strong-name verification was skipped: the private key is a CI secret.
- `tests/scripts/verify_symbols.py` passes (portable PDBs and Source Link) when `origin` is `https://github.com/NikaNats/Sentinel`. The check is case-sensitive, so a clone with a lowercase remote URL fails it. CI uses the correct URL.
- A clean `net10.0` and a clean `net11.0` web project, restoring `NikaNats.Sentinel.AspNetCore` `[1.0.0-preview.1]` from a local feed with NuGet.org for third-party packages only, build with 0 warnings using the packaged Quick Start `Program.cs`.
- `tests/scripts/verify-nuget-consumer.py` builds all 15 single-package consumers and the combined one, then needs Docker for TLS Redis. It was not run to the end here (no Docker daemon). The release job runs it.
- Not done: signing, publication, the three-replica demo (`samples/demo`, being built in the logout/demo work) and a real Keycloak logout.

## Before tagging

1. Merge the demo and logout PRs. The public preview waits for the three-replica demo and green required CI.
2. `version.json` must say `1.0.0-preview.N`. NBGV reads it from the committed tree, so an uncommitted edit changes nothing.
3. Move `[Unreleased]` in `CHANGELOG.md` under the version heading.
4. Confirm the one-time setup below.

## One-time setup (account owner)

All of this is described in `docs/nuget-adoption.md`. Only the account owner can do it.

- NuGet.org: a trusted publishing policy for repository `NikaNats/Sentinel`, workflow `security-pipeline.yml`, environment `nuget-release`. The `NikaNats.` ID prefix should be reserved, and the author signing certificate registered. Nothing exists on NuGet.org today (`nikanats.sentinel.aspnetcore` answers 404 on 2026-12-23).
- GitHub environment `nuget-release` (required reviewers, restricted to `release/**` and `v*` tags).
- Secrets `SENTINEL_SNK_BASE64`, `NUGET_SIGNING_PFX_BASE64`, `NUGET_SIGNING_PASSWORD`. Variables `NUGET_SIGNER_SHA256`, `NUGET_TIMESTAMP_URL`, `NUGET_USER`.

## Release

1. Push `release/1.0.0-preview.N` at the commit to release. `chaos-gate`, `contract-validation` and `migration-gate` run on it, and `publish-nuget` pushes to GitHub Packages after approval of `nuget-release`.
2. When those pass for the same SHA, tag that commit `v1.0.0-preview.N` and push the tag. `release-evidence` checks the three runs for that SHA, then the job publishes to NuGet.org and runs `verify_registry.py` against it.
3. In a clean project: `dotnet add package NikaNats.Sentinel.AspNetCore --version 1.0.0-preview.N`, then restore, build and run the README Quick Start.
4. Only then update the GitHub repository description.

## Suggested GitHub repository description

> Session revocation for ASP.NET Core APIs, starting with Keycloak and Redis.

Use it once the real-Keycloak logout check passes. Until then keep the current text.
