# Sentinel

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

Sender-constrained token validation for ASP.NET Core on .NET 10 (LTS) and .NET 11: DPoP (RFC 9449) proof validation with nonces
and replay detection, mTLS certificate binding (RFC 8705), session revocation, ACR step-up, idempotency and
Shared Signals (SSF/CAEP) receivers. Keycloak is the reference authorization server; Redis holds replay and
nonce state. The resource server requires Redis for proof replay checks.

> FAPI 2.0-oriented, not FAPI-certified. External conformance has not been established.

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

Use a new .NET 10 or .NET 11 ASP.NET Core API with one HTTPS OIDC issuer and a TLS-enabled Redis instance.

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

Keycloak sends a logout token only to the clients that took part in the user's session, and sets the token's `aud` to that client's ID. Sentinel accepts a logout token whose `aud` is `Sentinel:Audience`, so the client that holds the session must have that ID. Register the public URL of the endpoint, for example `https://api.example/v1/auth/backchannel-logout`, as that client's **Backchannel logout URL** and turn **Backchannel logout session required** off (see the choice below). When a user logs out or an administrator ends the session, Keycloak posts a signed logout token. Sentinel checks the signature, issuer, audience and events claim, and refuses a token with a `nonce`. A token without `sid` revokes every token that the user was issued up to that moment.

Choose the **Backchannel logout session required** setting on purpose:

- **Off (recommended).** Keycloak sends a logout token that names only the user, and Sentinel revokes every token that user was issued up to that moment. In a three-replica test with a user holding two sessions and a "log out everywhere" call, all 100 of 100 trials revoked both sessions on every replica. The cost: a logout on one device ends all of that user's sessions, because the token does not say which one.
- **On.** The logout token carries the session ID, so ending one session revokes only that session. In the same test ending one session worked in 100 of 100 trials, but a "log out everywhere" call revoked only one of the two sessions in 49 of 100 trials. Keycloak sent one logout request per call, and the session it left out stayed valid. We have not confirmed the cause. Use "on" only if you need per-session logout and can tolerate this, or check your Keycloak version first.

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
