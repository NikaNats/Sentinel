# Adopt Sentinel in a .NET 10 or .NET 11 API

Use this profile for one HTTPS issuer and clients that can sign a proof per request. The API validates access tokens. Keep login, enrollment, account recovery, identity records and token issuance with your identity provider. The application owns permissions, tenant isolation and business transactions. Compliance also needs deployment evidence and organizational controls.

## Five-minute check with built packages

With the .NET 11 SDK, the .NET 10 runtime, Python 3, Docker, OpenSSL and an existing directory of all 15 matching packages, run this from the checkout for that version. The test starts a disposable Redis container, creates local keys and uses temporary credentials. It needs access to NuGet.org for third-party dependencies.

```sh
python tests/scripts/verify-nuget-consumer.py ./artifacts/nuget
```

Expect a successful Release build, HTTPS timings and a final Verified line. The probe installs a single direct reference in a fresh project. It supplies an ephemeral issuer key locally, exercises TLS Redis, rejects plain HTTP, missing credentials and Bearer, handles a nonce challenge, reads the protected response and rejects a repeated proof. Run a separate staging check with the actual issuer, discovery, JWKS rotation and public proxy URL. Provisioning these services takes additional time.

## Choose a feed and pin the release

Check the [release workflow](../.github/workflows/security-pipeline.yml) for the exact commit and registry. Branch builds on main only test local artifacts. A stable release branch targets GitHub Packages and its version tag also targets NuGet.org. A preview publishes only from its tag, to both registries. Obtain the version from the successful publication job. A version in source or a local build is insufficient.

On NuGet.org use the standard NuGet.org source. For GitHub Packages, merge this into the consumer's NuGet.Config, preserving any other required mappings. Keep package credentials out of source control.

```xml
<configuration>
  <packageSources>
    <clear />
    <add key="sentinel" value="https://nuget.pkg.github.com/NikaNats/index.json" />
    <add key="nuget" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="sentinel"><package pattern="NikaNats.Sentinel.*" /></packageSource>
    <packageSource key="nuget"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
```

Inject `NuGetPackageSourceCredentials_sentinel` from a credential store with value
`Username=YOUR_LOGIN;Password=YOUR_READ_TOKEN;ValidAuthenticationTypes=Basic`.
Use a [GitHub Packages credential](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-nuget-registry) with package read access. Use an empty package cache for the initial verification.

In a .NET 10 or .NET 11 web project set SENTINEL_VERSION to the verified version without a leading v. For a shell supporting POSIX parameter expansion run

```sh
dotnet add package NikaNats.Sentinel.AspNetCore --version "[${SENTINEL_VERSION:?Set the verified release version}]"
dotnet restore --use-lock-file
dotnet restore --locked-mode
```

Commit packages.lock.json. Copy the [minimal host and settings](../src/README.nuget.md#minimal-host), replace the issuer, audience and Redis endpoint, and inject both secrets. Share the pepper across replicas and use a unique Redis prefix per environment and API. Serve HTTPS. Process trusted forwarded headers before UseSentinel. Confirm that /private returns 401 without a token and 200 with the authorized client.

## Provider compatibility

| Provider or token profile | Evidence and decision |
| --- | --- |
| Keycloak 26.6.4 | Reference deployment. Exercise the exact realm and client in staging. Check the access-token signing algorithm, DPoP binding and claim mappers. |
| [node-oidc-provider](https://github.com/panva/node-oidc-provider) 9.16.2 | Sign-in with PKCE, DPoP binding, nonce rotation, replay, audience and signature checks run in CI against the unmodified Quick Start ([interop test](../tests/interop/README.md)). Logout, SSF and key rotation at the issuer are not covered. |
| Other OIDC issuers, including Entra ID, Auth0 and Okta | No provider-specific qualification here. Check the actual tenant and grant against every requirement below before adoption. |
| Opaque tokens, Bearer-only clients or RS256-only access tokens | Incompatible with the one-package profile. Plan a separate integration or change the issuer and client profile before cutover. |
| Multiple issuers or existing custom authentication schemes | Use lower-level registrations and explicit policies. The Quick Start owns the Bearer scheme and default and fallback policies. |

Verify HTTPS discovery and key retrieval, the precise issuer and audience, PS256 or ES256 access tokens, current lifetime, sub, sid, acr and cnf.jkt. Synchronize clocks. Exercise wrong audience, revoked session, stale proof and a key change in staging. The presence of acr alone does not establish an assurance threshold.

## Migrate a Bearer API

1. Inventory public routes, named policies, required scopes, tenant checks and assurance levels. Keep the existing deployment available during staging.
2. Issue a DPoP-bound token to a test client. Keep the same private key through token use. Import [DpopGet.cs](../samples/DpopClient/DpopGet.cs) into a client with Microsoft.IdentityModel.JsonWebTokens. Pass a trusted fixed endpoint and a P-256 signing key.
3. Replace the existing default JwtBearer registration and authentication pipeline with the minimal host calls in an isolated deployment. Reapply business authorization explicitly. Compare the old and new route access matrices.
4. Move a small client cohort to the new deployment. Monitor 401, 403, 503, Redis latency and nonce retries. Stop rollout on unexpected access or elevated failures. Route back only to a previously approved deployment that preserves the required token binding and current revocation state.

```csharp
using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
var api = new Sentinel.Samples.DpopGet(new Uri("https://api.example/private"), proofKey);
using var response = await api.SendAsync(http, accessToken, cancellationToken);
response.EnsureSuccessStatusCode();
```

### Move clients in stages (migration mode)

If you cannot switch every client at once, set `Sentinel:Migration:AllowUnboundBearer` to `true` on the new deployment. It is off by default.

- A request with `Authorization: Bearer <token>` is accepted only when the token has **no** `cnf` claim. Your identity provider must therefore issue DPoP-bound tokens only to clients that have moved. Revocation, session and step-up checks still run for these requests.
- A token with any `cnf` claim (DPoP or mTLS) is refused as Bearer, so a stolen bound token gains nothing. A request that carries both a Bearer header and a `DPoP` header is also refused.
- Every accepted Bearer request increments the counter `auth.bearer.unbound_accepted` (meter `Sentinel.Auth.Metrics`). When it stays at zero for longer than your longest token lifetime, remove the setting.

Unbound Bearer tokens are exactly what DPoP protects against, so treat this mode as temporary.

Reuse the client and serialize calls per proof key. The example retries one GET after a nonce challenge. It does not acquire tokens or replay writes. Keep tokens, proofs, passwords and private keys out of logs.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| NU1101 or feed 401/403 | Verify publication, exact package ID, source mapping, credential name and read permissions. |
| Startup names a Sentinel setting | Supply the indicated key. Use bare Redis hosts with optional ports, TLS enabled, a separate password and a Base64 pepper decoding to 32 random bytes. |
| HTTP 400 | Check HTTPS and trusted proxy forwarding. |
| Repeated 401 | Inspect the challenge, fresh jti, nonce, token hash, public URL without query or fragment, key binding, clock and issuer claims. |
| 403 | Check the endpoint policy, scopes, tenant and assurance requirement. |
| 503 | Check TLS, Redis availability and failover. Preserve replay and revocation state during recovery. |

### Parallel requests with one proof key

When `RequireNonce` is on (the default in the quick-start host), Sentinel keeps one single-use nonce for each proof key (JWK thumbprint) in Redis. The server hands out the next nonce in every response, and a request that uses a nonce consumes it. Two requests that carry the same key at the same moment, to one API or to several replicas, therefore compete for the same nonce. The loser receives `401` with `error="use_dpop_nonce"` and a fresh `DPoP-Nonce` header. RFC 9449 allows this, and the client has to sign the request again with the new nonce.

What to do in a client that makes parallel calls with one key, such as a single-page app:

- Retry on `use_dpop_nonce`, with the nonce from the response, a few times and not only once. The rule "retry once" in the API reference is enough for sequential calls.
- Send calls that share a key one after another when that is cheap, for example the first call after a login.
- Do not treat this 401 as a revoked or expired session. Read the `error` value first.

In a three-replica test with one key, serial calls needed no retries, while three tasks that polled in parallel needed more than a hundred per trial. Nonce handling is unchanged for now; if a pilot team finds this a blocker, the options to weigh are several valid nonces per key or a short reuse window, each of which has a security cost.

### What Sentinel promises for logout

Sentinel rejects a token that a logout message covers once a replica has accepted the message and written it to the shared Redis, and for as long as Redis keeps that record. It cannot act on a message that never arrives, or on a record that Redis lost.

Ending one session and ending all of a user's sessions are separate capabilities, and Keycloak's **Backchannel logout session required** setting decides which one you can rely on. With it on, the logout token carries the session ID. With it off, the token names only the user, and Sentinel revokes every token that user was issued up to that moment.

| Keycloak action | Client setting | Result in the demo | p95, all three replicas | Status |
|---|---|---:|---:|---|
| End one session (admin deletes the session by id); the user's other session keeps working | session required on | 100/100 | 407 ms | supported |
| End all sessions of a user by ending each session by id | session required on | 100/100 | 404 ms | supported |
| End all sessions of a user ("logout user") | session required off | 100/100 | 407 ms | supported; ending one session this way also ends the user's others |
| End all sessions of a user ("logout user") | session required on | 0/100: one of two sessions stayed valid in every trial | not applicable | **not supported** |

Source: the "Three replicas, one logout" workflow, run 52024164654, Keycloak 26.6.4, 100 trials per row, each starting with two independent sessions of one user and a session of another user, three API replicas and a TLS Redis. In the last row Keycloak answered the admin call with 204, but the session it lists second stayed valid on all three replicas for the full 10 seconds, and the receiver never logged a logout for it in any of the 100 trials. The cause is on Keycloak's side: "logout user" with the setting on sends one back-channel logout for the user's sessions, not one per session (Keycloak issues [#22914](https://github.com/keycloak/keycloak/issues/22914) and [#27359](https://github.com/keycloak/keycloak/issues/27359)). The times start just before the admin request and include sequential polling of the replicas, so they bound the delay from above and say nothing about Redis latency. A login in the same second as a logout is reported separately, because token times have a resolution of one second.

So choose by what you need. With the setting **on**, end each session by id (the admin API's session delete); do not rely on "logout user". With it **off**, "logout user" works, and every logout then ends all of that user's sessions.

### Missed logouts and outages

Revocation depends on two things: the logout event reaching a replica, and Redis holding what that replica stored. The three-replica demo (`samples/demo/revocation.py`, workflow "Three replicas, one logout") measures both failures. It records what happens; it does not claim the result is good.

**A logout event that never arrives.** Keycloak sends each back-channel logout once and does not retry. With the receiver stopped, Keycloak logged `KC-SERVICES0057 ... UnknownHostException`, and the other replicas kept accepting the revoked session for the whole 10 s test window. Nothing replays the event afterward. The access token stays valid until its `exp`.

- *Who notices.* Sentinel cannot see a request that never arrived. Keycloak's server log is the first signal (`KC-SERVICES0057` for the logout URL). Sentinel counts what does arrive in `auth.backchannel_logout.requests`, tagged `accepted`, `rejected`, `store_failure` or `error`. Alert on a `store_failure` or `error` count above zero, and compare accepted logouts with the logouts you expect.
- *How the state is recovered.* Keep the access-token lifetime short, because that bounds a missed event. For a user whose logout was missed, revoke the subject directly with `ISubjectRevocationStore.RevokeTokensIssuedBeforeAsync` once a replica is healthy, from an operator tool you control. Asking Keycloak to log the user out again does nothing for sessions it has already ended.
- *When traffic may return.* A restarted replica reads the same Redis, so it needs no catch-up and can take traffic as soon as it is healthy. In the demo, after `api1` restarted, all three replicas still accepted the user whose logout was missed, which shows that a restart does not recover the event. Events missed during the outage are not replayed, so a session revoked in that window stays valid until its token expires, unless you revoke it as described above.
- *Would a load-balanced logout address help?* The demo sends logouts to `api1` only, so stopping `api1` loses the event. Every replica reads revocations from shared Redis, so a logout that any one replica receives is enforced by all of them. Point the Keycloak client's back-channel logout URL at the load balancer or service address and one stopped replica no longer loses the event, provided the balancer stops routing to it. This is reasoning from the design and has not been measured in the demo. The gap that remains is every receiver being unreachable at once, or the balancer itself being down.

**Redis unavailable.** With Redis stopped, all three replicas answered `503` on every request, for both the revoked and the other user, so protection fails closed. After Redis returned, requests were accepted again within about 2.4 s, and the revoked session stayed revoked after a normal container stop and start.

**Redis killed without a clean shutdown.** With the demo's default Redis settings (snapshots only), a revocation stored just before `kill -9` was lost: after the restart the revoked user was accepted again on all three replicas, with the access token still valid. A normal stop does not show this, because Redis writes a snapshot on a clean shutdown. With `appendonly yes` and `appendfsync always`, the same kill kept the revocation and the user stayed revoked. Revocation and replay state are security state, so run the Redis that holds them with the append-only file on. `always` costs write latency; `everysec` can lose up to about one second of writes on a crash, which was not tested here. For a managed Redis, check that its persistence and failover settings give the same guarantee, and test a failover before relying on it. Without persistence, a Redis crash can silently un-revoke sessions until their tokens expire.

### Startup error codes

`builder.AddSentinel()` and `app.UseSentinel()` stop the host with a coded message instead of starting with an unsafe configuration.

| Code | Meaning | Fix |
| --- | --- | --- |
| SNT001 | `Sentinel:Authority` is not a plain HTTPS issuer | Use the exact `iss` value of the access token, with `https://` and no credentials, query or fragment. |
| SNT002 | `Sentinel:Audience` is empty or contains whitespace | Use one exact `aud` value of the access token. |
| SNT003 | `Sentinel:Redis:EndPoint` is malformed | Use `host:port` entries separated by commas. Move any password to `Sentinel:Redis:Password`. |
| SNT004 | `Sentinel:Redis:UseSsl` is not `true` | Enable TLS on Redis. Plain-text Redis is refused because replay state is security-relevant. |
| SNT005 | `UseSentinel()` was called without `AddSentinel()` | Call `builder.AddSentinel()` before `builder.Build()`. |
| SNT006 | A required key is missing | Supply the key named in the message, for secrets through a secret provider. |
| SNT007 | The host started without `UseSentinel()` | Call `app.UseSentinel()` before mapping routes. |
| SNT008 | `Sentinel:PrivacyPepper` is not 32 random bytes in Base64 | Generate one with `openssl rand -base64 32` and share it across replicas. |
| SNT009 | `Sentinel:Migration:AllowUnboundBearer` is not `true` or `false` | Use a boolean, or remove the key. |

## Support and operations

Follow the [security policy](../SECURITY.md) for supported versions and private reporting. Upgrade all direct Sentinel references together, inspect the lockfile diff, run the packaged probe and repeat staging checks before promotion. Review [Redis recovery and key rotation](production-rollout.md) before rollback. Follow the [load testing runbook](SRE_LOAD_TESTING_RUNBOOK.md) to qualify throughput and availability on the actual topology.

## Local latency sample

On 2026-12-17 the unsigned local 1.0.0 packages built with SDK 10.0.302 produced the following client-side latencies. Each run used one warm connection, one P-256 key, 100 sequential protected GETs after the initial challenge, an in-process issuer key and Redis 7.4-alpine over TLS on Docker Desktop. Each duration includes proof signing and receipt of the response body.

| Consumer | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Windows with a test-only pinned Redis certificate | 3.45 ms | 5.51 ms | 7.78 ms |
| Linux container with the built-in Redis provider | 3.00 ms | 8.73 ms | 20.22 ms |

Add `--linux` to the probe command to run the consumer in the ASP.NET 11 container. These numbers describe one local run. They exclude token issuance, remote discovery and concurrent traffic. Measure sustained load, tail latency and failure recovery on the destination infrastructure before setting an SLO.

## Individual examples and migration

Each example runs in a new .NET 10 or .NET 11 project with one direct package reference. Use the version approved for your environment. The [host example](../src/README.nuget.md) exercises the HTTPS resource server. The smaller examples check individual contracts and do not provision external services.

* [Application](../src/nuget/Sentinel.Application.md)
* [Domain](../src/nuget/Sentinel.Domain.md)
* [DPoP](../src/nuget/Sentinel.DPoP.md)
* [EntityFrameworkCore](../src/nuget/Sentinel.EntityFrameworkCore.md)
* [Infrastructure](../src/nuget/Sentinel.Infrastructure.md)
* [Keycloak](../src/nuget/Sentinel.Keycloak.md)
* [Providers.Vault](../src/nuget/Sentinel.Providers.Vault.md)
* [Rar](../src/nuget/Sentinel.Rar.md)
* [Redis](../src/nuget/Sentinel.Redis.md)
* [SdJwt](../src/nuget/Sentinel.SdJwt.md)
* [Security.Abstractions](../src/nuget/Sentinel.Security.Abstractions.md)
* [Security.Diagnostics](../src/nuget/Sentinel.Security.Diagnostics.md)
* [Session](../src/nuget/Sentinel.Session.md)
* [SSF](../src/nuget/Sentinel.SSF.md)

When migrating from project references, remove the corresponding ProjectReference entries and align all direct package versions. Map NikaNats.Sentinel.* to the selected registry, restore into an empty cache and review transitive dependencies before committing packages.lock.json. Rebuild with locked restore. Check both a valid proof and a replay against the candidate, then compare authorization results with the previous deployment. Keep the previous binaries and configuration together for rollback. Never roll back replay state or discard keys still needed by active sessions.

Standalone DI users should supply the intended configuration to AddSentinelCore. Cryptography now binds the supplied section even when a different IConfiguration exists in the container. Verify the active key ID and test decryption of a pre-upgrade envelope before rollout.

## Release owner checklist

Protect the GitHub environment `nuget-release` with required review and restrict it to protected release branches and version tags. Keep signing material out of pull request jobs. Provision the strong-name secret SENTINEL_SNK_BASE64, the author certificate secrets NUGET_SIGNING_PFX_BASE64 and NUGET_SIGNING_PASSWORD, and variables NUGET_SIGNER_SHA256 (64 hex characters), NUGET_TIMESTAMP_URL (trusted HTTPS RFC 3161 service) and NUGET_USER (individual account). Use an ephemeral hosted runner. Register the public signing certificate with NuGet.org. Configure [Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing) for NikaNats/Sentinel, security-pipeline.yml and the exact environment name. The workflow exchanges OIDC identity for a temporary publishing key on tags.

Use stable major.minor.patch versions. Increment major for incompatible contracts, minor for compatible features and patch for compatible fixes. Compare public APIs and validate migrations before promotion. The release commit needs successful push runs on a release branch for migration, contracts, distributed chaos, SRE load, pentest evidence, FAPI and DAST. The release branch publishes to GitHub Packages after checks. Tag the same reviewed commit with the matching v-prefixed version to publish to NuGet.org. If either registry already has that version, verify the downloaded payload and signer. Stop on mismatch and issue a new version. Keep the SPDX file, provenance and matching symbol packages with the release record.

### Preview versions

A preview needs the same environment, keys and signatures as a stable release.

1. On a release branch, set `version` in `version.json` to the preview, for example `1.0.0-preview.1`, and push it.
2. Wait until the chaos, contract and migration workflows pass for that commit. The branch run of `security-pipeline.yml` publishes nothing and ends red: a branch still needs every stable check, and `release_packages.py` refuses preview packages on a branch.
3. Tag the same commit `v1.0.0-preview.1`. The tag run needs those three workflows and every check in `security-pipeline.yml`. It does not need the penetration test, FAPI, DAST or load evidence.

`release_packages.py` rejects a preview tag whose packages have any other version, so a preview tag cannot publish a stable version.
