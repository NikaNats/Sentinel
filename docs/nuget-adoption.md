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

## Add Sentinel to an existing application

`AddSentinel()` sets up authentication, authorization and middleware for the whole host. In an application that already has its own, check the five points below. Each one is pinned by a test in [ExistingAppFitTests](../tests/Sentinel.Tests.Unit/Unit/ExistingAppFitTests.cs).

### Your own default or fallback policy stops startup

`AddSentinel()` sets the default and the fallback policy: a signed-in user with `sub`, `sid` and `acr`. Only one policy can hold each place, so a second one would silently remove either Sentinel's rules or yours. Startup fails with `SNT012` instead, whether your `SetFallbackPolicy` or `SetDefaultPolicy` comes before or after `AddSentinel()`.

Put extra rules in named policies, and include Sentinel's requirements in them:

```csharp
builder.Services.AddAuthorizationBuilder().AddPolicy("orders.write", policy => policy
    .RequireAuthenticatedUser()
    .RequireClaim("sub").RequireClaim("sid").RequireClaim("acr")
    .RequireAssertion(context => context.User.FindFirst("scope")?.Value.Split(' ').Contains("orders.write") == true));
```

To add a rule to every endpoint, extend Sentinel's policy **after** `AddSentinel()`:

```csharp
builder.Services.AddAuthorization(options => options.FallbackPolicy = new AuthorizationPolicyBuilder()
    .Combine(options.FallbackPolicy!)
    .RequireClaim("tenant")
    .Build());
```

If you intend to replace the policies, set `Sentinel:AllowPolicyOverride=true`. The last registration then wins without a message, and endpoints may accept requests that carry no Sentinel token. Token and revocation checks still run while a Sentinel token is validated.

### An existing `Bearer` scheme stops startup

Sentinel registers its handler as `Bearer`, the name `AddJwtBearer()` uses by default. Startup fails with `SNT010`. Give your handler its own name and name it in its policies:

```csharp
builder.Services.AddAuthentication().AddJwtBearer("Partner", options => { /* your settings */ });

builder.Services.AddAuthorizationBuilder().AddPolicy("partner", policy => policy
    .AddAuthenticationSchemes("Partner").RequireAuthenticatedUser());
```

Endpoints with that policy keep accepting your tokens. They are not protected by Sentinel.

### Sentinel's scheme must stay the default

Startup fails with `SNT011` if you call `AddAuthentication("YourScheme")` or set `DefaultScheme`, `DefaultAuthenticateScheme` or `DefaultChallengeScheme`, before or after `AddSentinel()`. Remove that setting and name your scheme in the policies that use it. A scheme that a policy names, and that is not the default, keeps working. There is no override.

### Public endpoints and plain HTTP

The fallback policy protects every endpoint, so mark public ones with `.AllowAnonymous()`. `UseSentinel()` answers every plain HTTP request with 400, health probes included. Behind a TLS-terminating proxy, process trusted forwarded headers before `UseSentinel()`. For a probe that reaches the application over HTTP, add the health check middleware first:

```csharp
app.UseHealthChecks("/healthz"); // answers before Sentinel's HTTPS check
app.UseSentinel();
```

### A custom authorization result handler

Only one `IAuthorizationMiddlewareResultHandler` is active. Yours registered before `AddSentinel()` is replaced. Registered after, it replaces Sentinel's, and a step-up failure no longer tells the client which `acr` to ask for. To keep both, register yours after `AddSentinel()` and end by calling Sentinel's:

```csharp
internal sealed class MyResultHandler(IServiceProvider services) : IAuthorizationMiddlewareResultHandler
{
    private readonly StepUpAuthorizationResultHandler _stepUp =
        ActivatorUtilities.CreateInstance<StepUpAuthorizationResultHandler>(services);

    public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy,
        PolicyAuthorizationResult result)
    {
        // Your own handling here.
        return _stepUp.HandleAsync(next, context, policy, result);
    }
}

builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler, MyResultHandler>();
```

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

Revocation depends on two things: the logout message reaching a replica, and Redis holding what that replica stored. The three-replica demo (`samples/demo/revocation.py`, workflow "Three replicas, one logout") breaks each on purpose and records what happens. Measured with Keycloak 26.6.4, three replicas and a TLS Redis; the numbers below are from run 52044647782 unless noted.

**Give Keycloak one logout address, not one replica.** Every replica reads revocations from the shared Redis, so a logout that any replica receives is enforced by all of them. Register a shared address (a load balancer or service name) as the client's back-channel logout URL, and let it skip a replica that does not answer. The demo uses nginx with `max_fails=1 fail_timeout=3s` and `proxy_next_upstream error timeout http_502 http_503 http_504`. With one replica stopped, the other two rejected the revoked session 295 ms after the admin call (one sample). After the stopped replica returned, it was ready in 0.6 s and refused the revoked session at once, because it reads the same Redis. If you registered a single replica's address instead, stopping it loses the event.

**Every receiver down: the logout is lost.** Keycloak sends each back-channel logout once and does not retry. With all three replicas stopped, the logout was lost: after they returned, the revoked user's old token was accepted on all three replicas, until its expiry. Nothing in Sentinel can see a message that never arrived.

- *Who notices.* The shared address. In the demo it answered the logout request with 504, and nothing else logged the loss: Sentinel's counter `auth.backchannel_logout.requests` only counts requests that arrive, and the Keycloak warning lines we captured did not mention the failed delivery. Alert on 5xx from the logout path of your shared address, and on `auth.backchannel_logout.requests` with `result` of `store_failure`, `error` or `rejected`. This is the observed signal, not a guarantee that Keycloak always logs the failure.
- *How the state is recovered.* Revoke the user directly with `ISubjectRevocationStore.RevokeTokensIssuedBeforeAsync(subject, loggedOutAt, retainUntil)` from an operator tool you write. You need the user's `sub` and the time of the logout. The demo does this through a demo-only endpoint. After the call the old token was refused on all three replicas, the other user was served, and a login made after the logout was accepted. Tokens issued in the same second as `loggedOutAt` count as issued before it, because token times have a resolution of one second. Sentinel ships no ready-made operator endpoint.
- *When traffic may return.* Replicas can take traffic as soon as they are healthy (about 1 s in the demo), but until the operator has replayed the missed logouts, the old tokens of those users are accepted. If the loss may have affected many users and you cannot list them, keep access tokens short and hold traffic until the tokens issued before the outage have expired. Automatic recovery from a full outage is not promised.

**Redis stopped.** With Redis stopped, all three replicas answered `503` to every request, for the revoked and the other user, so protection fails closed. After it returned, requests were accepted again in about 2.3 s and the revoked session stayed revoked.

**Redis killed without a clean shutdown.** With snapshot-only settings (the demo's default), a revocation stored just before `kill -9` was lost: after the restart the revoked user was accepted again on all three replicas. With `appendonly yes` and `appendfsync always`, the revocation survived all 20 hard kills, and traffic was served again 3.0 s after the restart (median; 3.3 s at most). Use that setting, or a managed Redis with the same guarantee, for the Redis that holds revocation and replay state. `appendfsync everysec` can lose up to about a second of writes on a crash and was not tested. Test a failover of a managed Redis before relying on it.

**Redis returns empty.** If Redis comes back without its data (a new instance, a lost volume), every revocation is gone and Sentinel does not notice: the old token of the revoked user was accepted again on all three replicas, and the other user was served. Replaying the revocations with the operator tool restored the refusal, the other user stayed served, and a later login was accepted. Do not send traffic to a replaced Redis until the operator has replayed the revocations that are still within their token lifetime.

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
| SNT009 | `Sentinel:Migration:AllowUnboundBearer` is not a boolean | Set `true` or `false`, or remove it. |
| SNT009 | `Sentinel:Migration:AllowUnboundBearer` is not `true` or `false` | Use a boolean, or remove the key. |
| SNT010 | The application already has an authentication handler named `Bearer` | [Give yours its own name](#an-existing-bearer-scheme-stops-startup). |
| SNT011 | The application sets its own default authentication scheme | [Name your scheme in policies instead](#sentinels-scheme-must-stay-the-default). |
| SNT012 | The application sets its own default or fallback policy | [Use named policies or extend Sentinel's](#your-own-default-or-fallback-policy-stops-startup). |
| SNT013 | `Sentinel:AllowPolicyOverride` is not a boolean | Set `true` or `false`, or remove it. |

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

Protect the GitHub environment `nuget-release` with required review and restrict it to protected release branches and version tags. Keep signing material out of pull request jobs. Provision the strong-name secret SENTINEL_SNK_BASE64 and the variable NUGET_USER (individual account). Stable releases also need the author certificate secrets NUGET_SIGNING_PFX_BASE64 and NUGET_SIGNING_PASSWORD, and variables NUGET_SIGNER_SHA256 (64 hex characters) and NUGET_TIMESTAMP_URL (trusted HTTPS RFC 3161 service), and the public certificate registered with NuGet.org. NuGet.org rejects self-issued certificates, and the workflow expects a PFX file, while publicly trusted code signing keys issued since June 2023 live in hardware: choose the certificate and adapt the signing step together. Use an ephemeral hosted runner. Configure [Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing) for NikaNats/Sentinel, security-pipeline.yml and the exact environment name. The workflow exchanges OIDC identity for a temporary publishing key on tags.

Use stable major.minor.patch versions. Increment major for incompatible contracts, minor for compatible features and patch for compatible fixes. Compare public APIs and validate migrations before promotion. The release commit needs successful push runs on a release branch for migration, contracts, distributed chaos, SRE load, pentest evidence, FAPI and DAST. The release branch publishes to GitHub Packages after checks. Tag the same reviewed commit with the matching v-prefixed version to publish to NuGet.org. If either registry already has that version, verify the downloaded payload and signer. Stop on mismatch and issue a new version. Keep the SPDX file, provenance and matching symbol packages with the release record.

### Preview versions

A preview needs the same environment and strong-name key as a stable release, but no author certificate: its packages are not author-signed. NuGet.org adds its repository signature; the copies on GitHub Packages carry no signature. Do not register a certificate on the NuGet.org account before the preview, because NuGet.org then rejects unsigned versions.

1. On a release branch, set `version` in `version.json` to the preview, for example `1.0.0-preview.1`, and push it.
2. Wait until the chaos, contract and migration workflows pass for that commit. The branch run of `security-pipeline.yml` publishes nothing and ends red: a branch still needs every stable check, and `release_packages.py` refuses preview packages on a branch.
3. Tag the same commit `v1.0.0-preview.1`. The tag run needs those three workflows and every check in `security-pipeline.yml`. It does not need the penetration test, FAPI, DAST or load evidence.

`release_packages.py` rejects a preview tag whose packages have any other version, so a preview tag cannot publish a stable version.
