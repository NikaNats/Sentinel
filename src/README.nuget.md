# Sentinel

**Log out one device. Keep the others signed in.**

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

An administrator ends one of a user's sessions in Keycloak. Once an ASP.NET Core API replica has received that
logout and stored it in the shared Redis, every replica rejects the old token on its next request, although the
token has not expired. The same user's other session keeps working. This needs **Backchannel logout session
required** on and the session ended by its ID. The
[runnable example](https://github.com/NikaNats/Sentinel/tree/main/samples/Sentinel.Sample.SessionRevocation) shows it
with a real Keycloak, Redis and three replicas. Set it up in [your API](#minimal-host), then
[map the logout receiver](#revoke-sessions-when-a-user-logs-out).

> Known limits of the preview, measured in the three-replica demo (see the [consumer guide](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md)):
> - A logout that arrives while every receiver is down is lost. Keycloak does not resend it, and the revoked user's old token is accepted until it expires, unless the operator revokes it.
> - If Redis returns empty, earlier revocations are gone and Sentinel does not notice. Do not send traffic to a replaced Redis until the operator has replayed the revocations that are still within their token lifetime.
> - Revocation state survives a hard Redis kill only with `appendonly yes` and `appendfsync always` (or an equivalent managed Redis).
> - Neither recovery is automatic yet.

For .NET 10 (LTS) and .NET 11. Clients must send DPoP-bound tokens (RFC 9449), and Redis with TLS is required.

See the [consumer guide](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md)
for GitHub Packages access, provider compatibility, upgrades and troubleshooting.
Use the [GET client example](https://github.com/NikaNats/Sentinel/blob/main/samples/DpopClient/DpopGet.cs)
with the key that was used to obtain the token. Disable automatic redirects.

## Packages

| Package | Purpose |
|---|---|
| `NikaNats.Sentinel.AspNetCore` | Middleware, JwtBearer wiring, endpoints and filters (start here) |
| `NikaNats.Sentinel.DPoP` | DPoP proof validator and RFC 7638 thumbprints |
| `NikaNats.Sentinel.Redis` | Production nonce, `jti` replay and session-blacklist stores |
| `NikaNats.Sentinel.Keycloak` | Keycloak token refresh, exchange, revocation and admin clients |
| `NikaNats.Sentinel.EntityFrameworkCore` | PostgreSQL-backed stores and the hybrid L1/L2/L3 session blacklist |
| `NikaNats.Sentinel.SSF` | Security Event Token (RFC 8417) processing |
| `NikaNats.Sentinel.Rar` | Rich Authorization Requests (RFC 9396) matching |
| `NikaNats.Sentinel.SdJwt` | SD-JWT verification |
| `NikaNats.Sentinel.Providers.Vault` | HashiCorp Vault key and privacy-pepper provider |

## Minimal host

Use a new .NET 10 or .NET 11 ASP.NET Core API with one HTTPS OIDC issuer and a TLS-enabled Redis instance. For an application that already has authentication or policies, read
[add Sentinel to an existing application](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md#add-sentinel-to-an-existing-application) first:
Sentinel stops at startup on a conflicting
default scheme or policy.

```bash
dotnet add package NikaNats.Sentinel.AspNetCore
```

In Program.cs use the following setup.

```csharp
using Sentinel.AspNetCore.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.AddSentinel();
var app = builder.Build();
app.UseSentinel();
app.MapGet("/private", () => "protected");
app.Run();
```

Replace the example values in appsettings.json. Use the exact issuer and audience of the access token.

```json
{
  "Sentinel": {
    "Authority": "https://issuer.example/realms/demo",
    "Audience": "api",
    "Redis": {
      "EndPoint": "redis.example:6380",
      "UseSsl": true,
      "KeyPrefix": "demo:"
    }
  }
}
```

Supply two secrets through a secret provider or injected environment variables.

- `Sentinel__PrivacyPepper` holds 32 random bytes in Base64. Generate once per environment with `openssl rand -base64 32` and share across replicas.
- `Sentinel__Redis__Password` authenticates to Redis. Use a distinct key prefix per API and environment.

Serve HTTPS. Behind a reverse proxy, configure trusted proxies and process forwarded headers before
`UseSentinel()` so the public URL matches the proof. Plain HTTP is rejected.

The default and fallback policies protect endpoints including /private. Use `.AllowAnonymous()` only
for deliberately public endpoints. Require operation-specific scopes and assurance levels separately.
Named authorization policies must include their own claim requirements.

Clients send `Authorization: DPoP <access-token>` and a fresh `DPoP` proof with the token hash.
Handle a DPoP-Nonce challenge by signing a new proof with the supplied nonce. Use PS256 or ES256
access tokens with sub, sid, acr and cnf.jkt. Ordinary Bearer requests cannot access /private.
Proof replay protection uses Redis. Access-token single-use is optional and requires a fresh token
with a unique jti for every request.

This setup configures a resource server. It does not map identity management or SSF endpoints.
For custom authentication schemes or multiple issuers, use the individual registrations instead.

## Additional capabilities

Sender-constrained token validation: DPoP (RFC 9449) proof validation with nonces and replay detection, mTLS
certificate binding (RFC 8705), ACR step-up, idempotency and Shared Signals (SSF/CAEP) receivers. Keycloak is the
reference authorization server; Redis holds replay and nonce state.

> FAPI 2.0-oriented, not FAPI-certified. External conformance has not been established.

## Metrics export

`AddSecurityTelemetry()` registers Sentinel's activity source and meter but no exporter. Add the exporter in the
host, e.g. `AddOtlpExporter()` from `OpenTelemetry.Exporter.OpenTelemetryProtocol` (already a dependency), or a
Prometheus scrape endpoint via the prerelease `OpenTelemetry.Exporter.Prometheus.AspNetCore` package.

## Shared Signals (SSF) receiver for custom hosts

`POST {prefix}/ssf/events` is off unless `Ssf:Enabled=true`. In a host with SSF processing and routes configured, register the SET validator and
require the webhook token:

```csharp
builder.Services.AddSentinelSsfTokenValidation(issuer: keycloak["Authority"]!, audience: keycloak["Audience"]!);
```

```json
{ "Ssf": { "Enabled": true, "RequireAuthToken": true, "AuthToken": "<from secret store>" } }
```

`app.MapSentinelSsfReceiver()` maps only this endpoint. `SsfStreamClient` registers the stream at an SSF 1.0 transmitter. Alert on the log message
`NOT APPLIED`: it means that an event named a subject your host could not map to a user. See the
[API reference](https://github.com/NikaNats/Sentinel/blob/main/docs/04-API-REFERENCE.md).

## Revoke sessions when a user logs out

A revoked session is rejected on the next request of every API replica that shares the Redis state. To receive the logout from Keycloak, map the receiver:

```csharp
using Sentinel.AspNetCore.Endpoints;

app.MapSentinelBackchannelLogout();   // POST /v1/auth/backchannel-logout
```

Keycloak sends a logout token only to the clients that took part in the user's session, and sets the token's `aud` to that client's ID. Sentinel accepts a logout token whose `aud` is `Sentinel:Audience`, so the client that holds the session must have that ID. Register the public URL of the endpoint, for example `https://api.example/v1/auth/backchannel-logout`, as that client's **Backchannel logout URL** and set **Backchannel logout session required** as described under "What Sentinel promises" below. When a user logs out or an administrator ends the session, Keycloak posts a signed logout token. Sentinel checks the signature, issuer, audience and events claim, and refuses a token with a `nonce`. A token without `sid` revokes every token that the user was issued up to that moment.

### What Sentinel promises, and what the demo measured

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

Register a shared address, such as a load balancer, as the logout URL instead of one replica, so that one stopped replica cannot lose the message. A logout that never arrives is not retried by Keycloak. [Missed logouts and outages](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md#missed-logouts-and-outages) lists the measured recovery steps, including the Redis persistence setting that keeps revocations after a crash.

If a separate front-end client signs the user in, its logout token carries that client's ID. Set `Sentinel:Logout:Audience` to that Client ID and Sentinel accepts logout tokens addressed to it. The setting applies to logout tokens only; access tokens must still carry `Sentinel:Audience`. A logout token that Sentinel cannot validate is answered with 400, so the failure shows in the Keycloak logs. Test the setup against your realm before you rely on it.

## Production checklist

- Test discovery, key rotation, Redis failover, session revocation and nonce retries in staging.
- Configure trusted ingress, rate limits, monitoring and endpoint-specific authorization.
- Enable `FeatureFlags:Auth:JtiReplayEnforcement` only for single-use access tokens.
- Keep secrets outside source control and configure a rotation plan.

## Links

- Source, docs and threat model: https://github.com/NikaNats/Sentinel
- Security policy and reporting: https://github.com/NikaNats/Sentinel/blob/main/SECURITY.md
- Reference host: https://github.com/NikaNats/Sentinel/tree/main/samples/Sentinel.Sample.MinimalApi
