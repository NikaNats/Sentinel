# Release a preview (1.0.0-preview.N)

This is the procedure for publishing a `-preview.N` version with the existing release workflow (`security-pipeline.yml`, job `publish-nuget`). It adds no new process. A preview needs the `chaos-gate`, `contract-validation` and `migration-gate` workflows to have passed; the pen-test, FAPI, DAST and load evidence is not required (see `tests/scripts/release_gates.py`). The package READMEs say so.

## Verified locally (2026-12-23, commit before the version bump PR)

- All 15 projects pack at `1.0.0-preview.1` with `PublicRelease=true`, plus the template package.
- `tests/scripts/release_packages.py` accepts the feed for `refs/tags/v1.0.0-preview.1` (15 packages, `net10.0` and `net11.0` assemblies, preview notice in every README). Strong-name verification was skipped: the private key is a CI secret.
- `tests/scripts/verify_symbols.py` passes (portable PDBs and Source Link) when `origin` is `https://github.com/NikaNats/Sentinel`. The check is case-sensitive, so a clone with a lowercase remote URL fails it. CI uses the correct URL.
- A clean `net10.0` and a clean `net11.0` web project, restoring `NikaNats.Sentinel.AspNetCore` `[1.0.0-preview.1]` from a local feed with NuGet.org for third-party packages only, build with 0 warnings using the packaged Quick Start `Program.cs`.
- `tests/scripts/verify-nuget-consumer.py` builds all 15 single-package consumers and the combined one, then needs Docker for TLS Redis. It was not run to the end here (no Docker daemon). The release job runs it.
- Not done: signing, publication, and a run of the three-replica demo (`samples/demo/revocation.py`) on the release packages. The release job runs that demo.

## Before tagging

1. Required CI is green on the commit to release. The public preview also waits for the three-replica demo, which `publish-nuget` runs before anything is pushed.
2. `version.json` must say `1.0.0-preview.N`. NBGV reads it from the committed tree, so an uncommitted edit changes nothing.
3. Move `[Unreleased]` in `CHANGELOG.md` under the version heading, and put the release date on that heading.
4. Confirm the one-time setup below.

## One-time setup (account owner)

All of this is described in `docs/nuget-adoption.md`. Only the account owner can do it.

- NuGet.org: a trusted publishing policy for repository `NikaNats/Sentinel`, workflow `security-pipeline.yml`, environment `nuget-release`. Reserving the `NikaNats.` ID prefix is recommended. Nothing exists on NuGet.org today (`nikanats.sentinel.aspnetcore` answers 404 on 2026-12-23).
- GitHub environment `nuget-release` (required reviewers, restricted to `release/**` and `v*` tags).
- Secret `SENTINEL_SNK_BASE64`.
- Variable `NUGET_USER`: the nuget.org username (profile name) of the individual account that owns the trusted publishing policy, not an email address.

A preview needs no code signing certificate. Its packages are strong-named but not author-signed; NuGet.org adds its repository signature, and the GitHub Packages copies carry none. Before tagging, open the **Certificates** section of the NuGet.org account (and of the owning organization, if there is one) and confirm that no certificate is registered. A registered certificate makes NuGet.org [reject unsigned versions](https://learn.microsoft.com/nuget/nuget-org/package-signing-certificates), and it does so during validation, after the push has been accepted. Stable releases still require an author signature (see `docs/nuget-adoption.md`).

## Release

A preview is published by its tag only. A release branch cannot publish one: `release_gates.py` asks a branch for every stable check, and `release_packages.py` refuses preview packages on a branch. The branch exists so that the three required workflows run on `release/**` for the exact commit.

1. Push `release/1.0.0-preview.N` at the commit to release. `chaos-gate`, `contract-validation` and `migration-gate` run on it. The branch run of `security-pipeline.yml` publishes nothing and ends red (it waits for the pen-test, FAPI, DAST and load runs that a preview does not have). Open each of the three workflow runs for this SHA and confirm that it passed; the overall status of the branch does not show this. Then cancel the `security-pipeline.yml` run.
2. Tag that same commit `v1.0.0-preview.N` and push the tag. `release-evidence` checks the three runs for that SHA. The rest of `security-pipeline.yml` runs on the tag itself, so the core CI, packaging and the packaged demo run on this SHA. After approval of `nuget-release` the job publishes to GitHub Packages, then NuGet.org, and runs `verify_registry.py` against both.
3. The release succeeded only if the job is green, including both registry checks. If either registry does not take or serve a package, do not announce the release. A version on NuGet.org cannot be overwritten, so a change to package content needs the next `-preview.N`.
4. In a clean project with NuGet.org as the only package source: `dotnet add package NikaNats.Sentinel.AspNetCore --version 1.0.0-preview.N`, then restore, build and run the README Quick Start.
5. Record the commit SHA, the workflow run URL, the package version and the results of steps 3 and 4. The run's artifacts expire after 90 days at most.
6. Only then update the GitHub repository description.

## Same-SHA evidence the plan asks for

| Evidence | Where it comes from |
| --- | --- |
| chaos, contract, migration | Push runs on `release/**` for the SHA, checked by `release-evidence` |
| Core CI (build, tests, AOT, fuzzing, observability, acceptance, coverage) | `security-pipeline.yml` on the tag; `publish-nuget` needs all of it |
| Packaged single-issuer demo | `samples/demo/run.py ./artifacts/nuget` in `publish-nuget`, with the packages to be published |
| Three-replica revocation demo | `publish-nuget` runs `samples/demo/revocation.py ./artifacts/nuget --trials 100` on the packages to be published and fails when a supported profile fails. Its results are kept as the `revocation-results-<sha>` artifact |

A published preview does not approve a stable release. `1.0.0` still needs the author signature and the pen-test, FAPI, DAST and load evidence that `release_gates.py` requires.
