# Why Sentinel, and when not to use it

This page helps you decide whether Sentinel fits your API. It compares Sentinel with the realistic alternatives (checked on 2026-12-21) and lists the cases where you should pick something else.

## The problem

A stolen bearer token works for anyone who holds it. DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) binds an access token to a key that the client holds, so the API can reject a token that arrives without a fresh signature from that key. FAPI 2.0 requires sender-constrained tokens for exactly this reason.

ASP.NET Core's `JwtBearer` handler validates the token itself. It does not validate DPoP proofs (checked against .NET 11; the request is [dotnet/aspnetcore#58016](https://github.com/dotnet/aspnetcore/issues/58016)). A resource server has to add the proof checks itself, build them on a validator such as `Microsoft.IdentityModel.Dpop`, or use a package that wires them into the pipeline.

## What a resource server must check

RFC 9449 §4.3 and §7 require the API to check every request. Any implementation must cover at least the following, and must share replay state across every replica of the API.

| Check | Sentinel |
| --- | --- |
| Exactly one `DPoP` header of bounded size, parsed as a JWT | Yes (`invalid_dpop`, `invalid_dpop_header_size`) |
| `typ` is `dpop+jwt` | Yes (`invalid_typ`) |
| Asymmetric algorithm from an allow-list, never `none` or HMAC | Yes (`unsupported_algorithm`) |
| Public `jwk` present, without private members | Yes (`missing_jwk`, `invalid_jwk`) |
| Signature verifies with that `jwk` | Yes (`invalid_signature`) |
| `htm` and `htu` match the actual method and public URL, including behind a proxy | Yes |
| `iat` inside a narrow window | Yes (`missing_iat`) |
| `jti` present and never seen before by any replica | Yes, Redis `SET NX` with TTL (`missing_jti`) |
| Server nonce issued and rotated when required | Yes (`use_dpop_nonce`, Redis nonce store) |
| `ath` equals the hash of the presented access token | Yes (`invalid_ath`) |
| Token `cnf.jkt` equals the RFC 7638 thumbprint of the proof key | Yes (`missing_cnf_jkt`, `unsupported_key_type`) |
| Downgrade from `DPoP` to `Bearer` refused for bound tokens | Yes, DPoP is the default and fallback policy |
| Fail closed when the replay store is unavailable | Yes (HTTP 503) |

A host adds four lines of code and one configuration section (see the [README](../README.md#add-sentinel-to-an-api)). The DPoP code has dedicated tests, a SharpFuzz target and Stryker mutation testing that fails CI below 90% (the DPoP package scores 97.9%).

## What Keycloak already does, and what stays with your API

Checked on 2026-12-22 against the [Keycloak DPoP guide](https://www.keycloak.org/securing-apps/dpop) and the [Keycloak SSF guide](https://www.keycloak.org/securing-apps/ssf-support).

| Concern | Keycloak | Sentinel |
| --- | --- | --- |
| Issue DPoP-bound access and refresh tokens (`cnf.jkt`), require DPoP per client, validate proofs at its own token, UserInfo, logout and admin endpoints | Yes, officially documented (since 26.4) | Not our job. We rely on it. |
| Validate the DPoP proof on **your API's** requests: `htm`, `htu`, `ath`, `cnf.jkt` match, replay detection, nonces across replicas | No. The guide says "the Resource Server" performs this check. | Yes. This is the core of Sentinel. |
| Standard token exchange (RFC 8693), password change, account deletion, user and profile management, social login brokering | Yes (token exchange, Account API, Admin API, identity brokering) | **Removed.** Sentinel no longer wraps these. Use Keycloak directly. |
| Send security events (CAEP/RISC) as a Shared Signals transmitter | Experimental, and the guide says not to use it in production. Receiver role is only on its roadmap. | Receives and acts on events: revokes sessions and tokens immediately. |
| Revoke a session so that **every API replica** rejects it at once | Ends the session at Keycloak. Access tokens stay valid until they expire unless the API checks. | Yes: blacklist shared through Redis, back-channel logout, SSF events, `sid` check on each request. |
| Step-up (`acr`, `auth_time`) enforcement on sensitive endpoints | Issues the claims | Enforces them per endpoint |

Proof validation with shared replay state is no longer unique to Sentinel (see the alternatives below). What the alternatives leave to you is the session layer: rejecting a revoked session on every replica at once, enforcing step-up per endpoint and receiving security events. That layer is where Sentinel is meant to be the default choice for Keycloak-backed APIs.

So Sentinel is the API-side half of what Keycloak issues. It keeps what the identity provider cannot do for a resource server (proof checks, shared replay state, immediate session rejection, step-up enforcement) and no longer ships admin wrappers that Keycloak already provides.

## Sentinel or Microsoft's validator?

[Microsoft.IdentityModel.Dpop](https://www.nuget.org/packages/Microsoft.IdentityModel.Dpop) is a good, MIT-licensed proof validator from the team behind the ASP.NET Core token handlers. It covers the proof rows of the table above and fails closed when no replay protection is configured. It is a building block: it has no ASP.NET Core middleware, no shared replay store and no nonce issuance (checked in version 8.25.0).

We built the missing part to see what it takes: [`HandBuiltDpop.cs`](../tests/Sentinel.Benchmarks/HandBuiltDpop.cs), about 60 lines of code without comments and braces. **If you only need proof validation and replay detection, those lines may be all you need, and Microsoft maintains the hard part.**

| | JwtBearer + `Microsoft.IdentityModel.Dpop` + about 60 lines | Sentinel |
| --- | --- | --- |
| Proof, `ath` and `cnf.jkt` validation | Yes | Yes |
| Replay detection across replicas | Yes, the Redis store is part of those lines | Included |
| Server nonces, issued and rotated | You write them | Included, on by default |
| 503 instead of 401 or 500 when Redis is down | You write it | Included |
| Session and user revocation, logout | You write it | Included |
| Step-up (`acr`), RAR, SD-JWT, SSF/CAEP | Not covered | Optional modules |
| CPU per validated proof | 0.26 ms | 0.27 ms |
| Whole request in memory, including the client's signature | 1.04 ms | 1.15 ms |
| Maintainer | Microsoft | One person |

The timings are from [performance](performance.md); the difference is within the noise for the validator and about 10% for the whole request. Choose Sentinel for the rows below the first two, not for speed.

## Alternatives

| Option | Choose it when | Trade-off |
| --- | --- | --- |
| **Sentinel** | You need DPoP on ASP.NET Core under a permissive license, with replay state shared across replicas, session revocation and step-up in one place. | Young project with one maintainer. Tested issuers: Keycloak and node-oidc-provider. Not FAPI-certified. Requires Redis with TLS. |
| [Microsoft.IdentityModel.Dpop](https://www.nuget.org/packages/Microsoft.IdentityModel.Dpop) | You need proof validation and are willing to own the pipeline code around it. | No middleware, shared replay store or nonce issuance. See the comparison above. |
| [Duende.AspNetCore.Authentication.JwtBearer](https://www.nuget.org/packages/Duende.AspNetCore.Authentication.JwtBearer) | You already run Duende IdentityServer, or you want the most widely used .NET DPoP API package. Version 1.0 (February 2026) covers replay detection and server nonces on top of `IDistributedCache`, so you can share replay state with Redis there too. | Source-available, not open source. Production use needs a Duende license (a free Community Edition exists for qualifying organizations). DPoP only: no session revocation, step-up enforcement or SSF receiver. |
| [Auth0.AspNetCore.Authentication.Api](https://www.nuget.org/packages/Auth0.AspNetCore.Authentication.Api) | Auth0 is your issuer. Apache-2.0, with DPoP modes for gradual migration (allowed, required, disabled). | Ties the API to Auth0. |
| [AspNet.KeyCloak.DPoP](https://www.nuget.org/packages/AspNet.KeyCloak.DPoP) | You use Keycloak on .NET 10 and want a small Apache-2.0 package. | Its documentation does not mention a replay store. Check that before you rely on it. |
| [EasySsf](https://www.nuget.org/packages/EasySsf) | You need only a Shared Signals receiver on .NET 10. Apache-2.0, supports push and poll delivery and token or session revocation, and reports passing the OpenID Foundation's SSF and CAEP receiver plans. | Describes itself as experimental (0.9.0). It does not cover DPoP. |
| [redb.Identity.Resource.Dpop](https://www.nuget.org/packages/redb.Identity.Resource.Dpop) | You use its identity server and want its matching DPoP check for the API. Apache-2.0, .NET 10 and 11. | Its documentation describes no replay detection or nonces on the API side. |
| [EbrahimMansur.Dpop.AspNetCore](https://www.nuget.org/packages/EbrahimMansur.Dpop.AspNetCore) | You are on .NET 8 or 9 and want a small MIT package. | Its default stores are in memory, so replicas do not share replay state until you replace them. |
| Gateway enforcement | DPoP is enforced at an API gateway or service mesh that you already operate. | The API must trust the gateway hop. Step-up and revocation still need application context. |
| Hand-written checks on top of `JwtBearer` | You need a narrow subset and can own the cryptographic review. | Every row of the table above, distributed replay state and long-term maintenance are yours. |
| Bearer tokens only | Short-lived tokens, private network, low value. | Any leaked token can be replayed until it expires. |

## When not to use Sentinel

- Your issuer emits opaque tokens, or only RS256 access tokens. Sentinel expects JWT access tokens signed with PS256 or ES256.
- Clients cannot sign a proof per request, and you cannot change them. Sentinel's default and fallback policies require DPoP.
- You cannot run Redis with TLS. Replay and nonce state must be shared, so plain-text or in-process stores are refused.
- You need a FAPI conformance certificate today. Sentinel targets FAPI 2.0 but has no OpenID Foundation certification.
- You need a vendor support contract or a guaranteed response time. Support is best effort (see [SUPPORT.md](../SUPPORT.md)).
- You need only proof validation and replay detection. Microsoft's validator with a small Redis store is less to depend on.
- Your issuer is neither Keycloak nor node-oidc-provider and you cannot test it yourself. Other issuers are not qualified here (see [provider compatibility](nuget-adoption.md#provider-compatibility)).
- You need .NET 9 or older. Only `net10.0` and `net11.0` are built.

## Exit strategy

Sentinel sits behind standard ASP.NET Core authentication and authorization. To remove it, replace `AddSentinel()`/`UseSentinel()` with your own `JwtBearer` registration and authorization policies, migrate clients back to Bearer or to another DPoP validator, and drop the Redis key prefix after the longest token lifetime has passed. Access tokens and client keys are issued by your identity provider, so nothing has to be re-issued.
