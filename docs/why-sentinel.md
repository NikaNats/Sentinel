# Why Sentinel, and when not to use it

This page helps you decide whether Sentinel fits your API. It compares Sentinel with the realistic alternatives and lists the cases where you should pick something else.

## The problem

A stolen bearer token works for anyone who holds it. DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) binds an access token to a key that the client holds, so the API can reject a token that arrives without a fresh signature from that key. FAPI 2.0 requires sender-constrained tokens for exactly this reason.

ASP.NET Core's `JwtBearer` handler validates the token itself. It does not validate DPoP proofs out of the box (checked against .NET 10; check the release notes of the .NET version you run). A resource server therefore has to add the proof checks on its own.

## What a resource server must check

RFC 9449 §4.3 and §7 require the API to check every request. A hand-written implementation must cover at least the following, and must share replay state across every replica of the API.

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

In this repository the DPoP validator, its middleware and the Redis stores take about 1,800 lines of C#, covered by about 1,300 lines of dedicated DPoP tests plus DPoP cases in the unit and security suites, a SharpFuzz target and Stryker mutation testing that fails CI below 90% (the DPoP package scores 99.6%). Full proof validation costs about 0.23 ms of CPU, 2.6 times a bare signature check (see [performance](performance.md)). A host adds four lines of code and one configuration section (see the [README](../README.md#add-sentinel-to-an-api)).

## Alternatives

| Option | Choose it when | Trade-off |
| --- | --- | --- |
| **Sentinel** | You need DPoP on ASP.NET Core under a permissive license, with replay state shared across replicas, session revocation and step-up in one place. | Young project with one maintainer. Keycloak is the only qualified issuer. Not FAPI-certified. Requires Redis with TLS. |
| [Duende.AspNetCore.Authentication.JwtBearer](https://www.nuget.org/packages/Duende.AspNetCore.Authentication.JwtBearer) | You already run Duende IdentityServer, or you want the most widely used .NET DPoP API package. | Source-available, not open source. Production use needs a Duende license (a free Community Edition exists for qualifying organizations). DPoP only, no session revocation or SSF receiver. |
| An identity provider's own API SDK | You use one hosted provider and its SDK supports DPoP for APIs. | Ties the API to that provider. Check its maturity and DPoP coverage. |
| Gateway enforcement | DPoP is enforced at an API gateway or service mesh that you already operate. | The API must trust the gateway hop. Step-up and revocation still need application context. |
| Hand-written checks on top of `JwtBearer` | You need a narrow subset and can own the cryptographic review. | Every row of the table above, distributed replay state and long-term maintenance are yours. |
| Bearer tokens only | Short-lived tokens, private network, low value. | Any leaked token can be replayed until it expires. |

## When not to use Sentinel

- Your issuer emits opaque tokens, or only RS256 access tokens. Sentinel expects JWT access tokens signed with PS256 or ES256.
- Clients cannot sign a proof per request, and you cannot change them. Sentinel's default and fallback policies require DPoP.
- You cannot run Redis with TLS. Replay and nonce state must be shared, so plain-text or in-process stores are refused.
- You need a FAPI conformance certificate today. Sentinel targets FAPI 2.0 but has no OpenID Foundation certification.
- You need a vendor support contract or a guaranteed response time. Support is best effort (see [SUPPORT.md](../SUPPORT.md)).
- Your issuer is not Keycloak and you cannot test it yourself. Other issuers are not qualified here (see [provider compatibility](nuget-adoption.md#provider-compatibility)).
- You need .NET versions older than .NET 11. Only `net11.0` is built.

## Exit strategy

Sentinel sits behind standard ASP.NET Core authentication and authorization. To remove it, replace `AddSentinel()`/`UseSentinel()` with your own `JwtBearer` registration and authorization policies, migrate clients back to Bearer or to another DPoP validator, and drop the Redis key prefix after the longest token lifetime has passed. Access tokens and client keys are issued by your identity provider, so nothing has to be re-issued.
