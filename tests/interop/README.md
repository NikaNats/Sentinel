# Issuer interoperability

Checks that Sentinel works with an identity provider other than Keycloak. The API under test is the unmodified [QuickStart sample](../../samples/Sentinel.Sample.QuickStart/Program.cs): only its configuration changes.

| Issuer | Client | Flow |
| --- | --- | --- |
| [node-oidc-provider](https://github.com/panva/node-oidc-provider) 9.16.2 | [openid-client](https://github.com/panva/openid-client) 6.9.1 | Authorization code, PKCE, DPoP, ES256 JWT access token |

Neither package shares code with Sentinel, so the proofs, nonces and tokens come from an independent implementation.

```sh
dotnet build samples/Sentinel.Sample.QuickStart -c Release -p:SkipGetBuildVersion=true -p:NBGV_Disable=true
npm ci --ignore-scripts --prefix tests/interop/oidc-provider
npm test --prefix tests/interop/oidc-provider
```

Needs Node.js 22, OpenSSL and a `redis-server` built with TLS. Keys, certificates and passwords are generated per run and removed at the end.

The issuer needs one setting beyond DPoP: put `sid` and `acr` into the access token (`extraTokenClaims` in `issuer.mjs`), because Sentinel's default policy requires both.

This covers sign-in, key binding, replay, nonce rotation, audience and signature checks. It does not cover back-channel logout, Shared Signals, key rotation at the issuer or load.
