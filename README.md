<h1 align="center">
  <a href="docs/assets/brand/sentinel-mark.png"><img src="docs/assets/brand/banner.svg" alt="Sentinel — Security libraries for ASP.NET Core" width="100%"></a>
</h1>

<p align="center">
  <a href="https://github.com/NikaNats/Sentinel/actions/workflows/security-pipeline.yml"><img src="https://github.com/NikaNats/Sentinel/actions/workflows/security-pipeline.yml/badge.svg?branch=main" alt="Sentinel Core CI on main"></a>
  <a href="https://github.com/NikaNats/Sentinel/actions/workflows/contract-validation.yml"><img src="https://github.com/NikaNats/Sentinel/actions/workflows/contract-validation.yml/badge.svg?branch=main" alt="Contract validation on main"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/NikaNats/Sentinel"><img src="https://api.scorecard.dev/projects/github.com/NikaNats/Sentinel/badge" alt="OpenSSF Scorecard"></a>
  <a href="global.json"><img src="https://img.shields.io/badge/.NET-10%20LTS%20%7C%2011-512BD4" alt=".NET 10 LTS and .NET 11"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2675f9" alt="Apache License 2.0"></a>
</p>

## Log out one device. Keep the others signed in.

**Status: preview.** It has had no independent penetration test. Do not use it in production.

An administrator ends one of a user's sessions in Keycloak. Once an ASP.NET Core API replica has received that logout and stored it in the shared Redis, every replica rejects the old token on its next request, although the token has not expired. The same user's other session keeps working. This needs **Backchannel logout session required** on and the session ended by its ID: see [what is supported](src/README.nuget.md#what-sentinel-promises-and-what-the-demo-measured). A logout that never arrives is [not recovered](docs/nuget-adoption.md#missed-logouts-and-outages).

See it with a real Keycloak, TLS Redis and three API replicas (.NET 11 SDK, Docker Compose v2, OpenSSL, Python 3):

```sh
python samples/Sentinel.Sample.SessionRevocation/run.py
```

```text
After     api1  api2  api3
  A1       401   401   401     the ended session
  A2       200   200   200     same user, other session
  B        200   200   200     another user
```

[How the example works and what to copy from it](samples/Sentinel.Sample.SessionRevocation/README.md)

![The client gets a token from its identity provider. Sentinel checks each request inside ASP.NET Core and shares state across API replicas through Redis.](docs/assets/brand/request-flow.svg)

**Is it a fit?** Sentinel runs inside your API, on .NET 10 LTS and .NET 11. Keycloak signs users in, issues the tokens and manages accounts. It is for teams that run Keycloak, want revoked sessions to stop working before their tokens expire and are willing to run Redis with TLS. If you only need DPoP proof validation, [compare the alternatives](docs/why-sentinel.md); it may be less to depend on. It is not a fit for opaque or RS256-only tokens, clients that cannot sign proofs, or deployments without TLS Redis.

## Quick start

See it work with only the [.NET SDK 11.0.101](global.json). One process starts a protected API and calls it as the token's owner and as an attacker:

```sh
dotnet run --project samples/Sentinel.Sample.LocalDemo
```

```text
ok   401  stolen token sent as Bearer
ok   401  stolen token, attacker's own key
ok   200  token with its owner's key
ok   401  the same proof sent again
ok   401  valid token after logout
```

The [local demo](samples/Sentinel.Sample.LocalDemo/README.md) replaces Redis and the identity provider with in-process stand-ins. For the real ones, run the full demo with Docker Compose v2 (Linux containers), Python 3.10+, OpenSSL and access to NuGet.org.

```sh
python samples/demo/run.py
```

The full demo builds the packages locally, creates a temporary Keycloak realm and calls a protected HTTPS endpoint. It checks Bearer rejection, DPoP access, authorization code with PKCE and token refresh. Look for `Verified DPoP refresh_token against the protected API.`

[Demo setup and cleanup](samples/demo/README.md) · [Standalone Compose template](templates/README.md) · [DPoP client example](samples/DpopClient/DpopGet.cs)

## Add Sentinel to an API

1. [Configure a trusted feed](docs/nuget-adoption.md#choose-a-feed-and-pin-the-release) and replace `<version>` with a published release. A passing CI build does not publish packages.
2. [Configure the host](src/README.nuget.md#minimal-host) with the exact HTTPS issuer, audience, TLS Redis endpoint and key prefix. Supply the Redis password and privacy pepper through a secret provider.
3. Register Sentinel before building the host and add its middleware before mapping routes.

```sh
dotnet add package NikaNats.Sentinel.AspNetCore --version "<version>"
```

```csharp
using Sentinel.AspNetCore.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.AddSentinel();

var app = builder.Build();
app.UseSentinel();
app.MapGet("/private", () => "protected");
app.Run();
```

The default and fallback policies require DPoP. If your application already has authentication or policies, read [add Sentinel to an existing application](docs/nuget-adoption.md#add-sentinel-to-an-existing-application) first. For an existing Bearer API, [migrate clients in stages](docs/nuget-adoption.md#migrate-a-bearer-api) and preserve your application’s authorization rules.

To make a logout at Keycloak reject the session on every replica, map the receiver and register it as the back-channel logout URL of the Keycloak client that holds the user's session (its Client ID must equal `Sentinel:Audience`; for a separate front-end client set `Sentinel:Logout:Audience` to its Client ID). Which Keycloak setting and which logout action are supported is listed in the measured table there. See [revoke sessions when a user logs out](src/README.nuget.md#revoke-sessions-when-a-user-logs-out).

```csharp
using Sentinel.AspNetCore.Endpoints;

app.MapSentinelBackchannelLogout();   // POST /v1/auth/backchannel-logout
```

<details>
<summary>How Sentinel handles a repeated DPoP proof</summary>

```mermaid
sequenceDiagram
    participant C as Client
    participant I as Issuer
    participant A as API + Sentinel
    participant R as Redis
    C->>I: Token request with proof
    I-->>C: Access token bound to the client key
    C->>A: GET /private with token and fresh proof
    A->>A: Verify token, key, method and URL
    A->>R: Record proof ID if new
    R-->>A: First use
    A-->>C: 200 OK
    C->>A: Repeat the same proof
    A-->>C: 401 Unauthorized
```

A client can reuse a valid access token under the default policy. It must sign a **new proof** for each request, including retries. Behind a proxy, [preserve the public HTTPS URL](src/README.nuget.md#minimal-host) so it matches the signed request.

</details>

<details>
<summary>Local measurements for 100 protected requests per environment</summary>

![Client latency in milliseconds at p50, p95 and p99. Windows recorded 3.45, 5.51 and 7.78. The Linux container recorded 3.00, 8.73 and 20.22.](docs/assets/brand/local-latency.svg)

Each run used one warm connection and 100 sequential GETs after the initial challenge. Timing includes proof signing and reading the response body. The Redis configurations differed between runs. [Measurement setup and limits](docs/nuget-adoption.md#local-latency-sample)

</details>

## Additional capabilities

- **Require stronger sign-in for sensitive actions.** Check `acr` and `auth_time` per endpoint, for example before a transfer is approved.
- **React to security events.** Receive Shared Signals (SSF/CAEP) events from other systems and turn them into revocations.
- **Keep stolen tokens useless.** Tokens are bound to the client's key with DPoP (RFC 9449). Sentinel checks each proof, shares replay state across replicas and offers a [migration mode](docs/nuget-adoption.md#move-clients-in-stages-migration-mode) for Bearer APIs.
- **Add modules when you need them.** Rich authorization details (RAR) and selective disclosure (SD-JWT) are optional.

## Documentation

| Task | Guides |
| --- | --- |
| Integrate a client | [Issuer interoperability test](tests/interop/README.md) · [Provider compatibility](docs/nuget-adoption.md#provider-compatibility) · [HTTP without the SDK](docs/SDK_LESS_INTEGRATION_GUIDE.md) · [Troubleshooting](docs/nuget-adoption.md#troubleshooting) |
| Choose modules | [Why Sentinel](docs/why-sentinel.md) · [Package guide](src/README.nuget.md#packages) · [Architecture](docs/02-ARCHITECTURE.md) · [API reference](docs/04-API-REFERENCE.md) |
| Deploy and operate | [Configuration](docs/05-CONFIGURATION-REFERENCE.md) · [Production rollout](docs/production-rollout.md) · [Operations](docs/08-OPERATIONS-RUNBOOK.md) |
| Evaluate the release | [Performance](docs/performance.md) · [Threat model](docs/LIVING_THREAT_MODEL.md) · [Test strategy](docs/07-TESTING-AND-QUALITY-ASSURANCE.md) · [Load testing](docs/SRE_LOAD_TESTING_RUNBOOK.md) |

Sentinel targets FAPI 2.0. It has no OpenID Foundation certification. Review the [conformance procedure](docs/OIDF_FAPI_CONFORMANCE_RUNBOOK.md) for your deployment profile.

[All documentation](docs/README.md) · [Roadmap](ROADMAP.md) · [Governance](GOVERNANCE.md) · [Support](SUPPORT.md) · [Contributing](CONTRIBUTING.md) · [Report a vulnerability privately](SECURITY.md) · [Apache 2.0 license](LICENSE)
