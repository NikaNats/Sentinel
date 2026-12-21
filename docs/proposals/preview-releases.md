# Proposal: preview packages before 1.0.0

> **Status**: Proposed. Nothing in the release workflow has changed. The maintainer decides.

## Problem

Nobody can install Sentinel from NuGet.org yet. The [release workflow](../../.github/workflows/security-pipeline.yml) publishes only after an independent penetration test, a FAPI conformance run, DAST, chaos, load and migration checks pass for the same commit. Those gates suit a stable release. They also mean that the project gets no outside users, and so no outside feedback, until it has paid for a penetration test.

## Proposal

Allow versions such as `1.0.0-preview.1`, which NuGet hides unless the user asks for prerelease packages.

| Gate | Stable | Preview |
| --- | --- | --- |
| Build, all test suites, coverage, mutation score, fuzzing, Native AOT | Required | Required |
| Secret, dependency, SAST and infrastructure scans | Required | Required |
| SBOM, provenance, strong name, author signature | Required | Required |
| Chaos, contract and migration checks | Required | Required |
| Load test, DAST | Required | Optional |
| FAPI conformance run | Required | Optional |
| Independent penetration test | Required | **Not required, and stated in the package README** |

Stable releases keep every gate they have today.

## Risk

Someone may run a preview in production without an independent assessment. The version suffix, a notice at the top of the package README and SECURITY.md would say so. If that risk is not acceptable, keep the current policy.

## What it would take

1. Accept `-preview.N` in `tests/scripts/release_packages.py`, and only for a tag with the same suffix.
2. Split the `release-evidence` job by stable or preview tag.
3. Add the notice to the package README and `SECURITY.md`.
4. Maintainer only: create the `nuget-release` environment with a required reviewer, the strong-name key, the author-signing certificate and the Trusted Publishing registration listed in the [release owner checklist](../nuget-adoption.md#release-owner-checklist). An author-signing certificate costs money; previews could rely on NuGet.org's repository signature instead.

## Decision needed

- **Approve**: steps 1 to 3 go into a separate pull request.
- **Decline**: delete this file. The stable gates remain the only path.
