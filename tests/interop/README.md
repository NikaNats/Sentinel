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

This covers sign-in, key binding, replay, nonce rotation, audience and signature checks. It does not cover back-channel logout or key rotation at the issuer.

`npm run replicas` starts three copies of the quick start that share one Redis. It rotates requests between them, then sends each of 50 proofs to all copies at once, eight requests per proof. Exactly one request per proof may succeed. The test also prints requests per second, but has no throughput threshold.

# Shared Signals receiver

[`ssf-receiver`](ssf-receiver) runs two test plans of the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite) (release v5.3.5) against Sentinel's push endpoint and `SsfStreamClient`:

- `openid-ssf-receiver-test-plan` (Shared Signals Framework 1.0)
- `openid-ssf-receiver-caep-test-plan` (CAEP Interoperability Profile)

```sh
dotnet build tests/interop/ssf-receiver -c Release -p:SkipGetBuildVersion=true -p:NBGV_Disable=true
tests/interop/ssf-receiver/run.sh
```

Needs Linux with Docker, OpenSSL and a JDK. CI runs it when the receiver changes and once a week, and fails unless every module reports `PASSED`. The logs are attached to the workflow run.

The host uses Sentinel's endpoint, SET validation, processor and Redis stores. The user directory and the revocation at the identity provider are stand-ins; the run checks that the acknowledged events reached them.

Read the result with these limits in mind:

- Both plans are marked alpha by the OpenID Foundation and are not part of a certification program. A pass is not a certification.
- Only push delivery and a static access token to the transmitter are covered. Sentinel does not support poll delivery. The access-token-expiry module needs a dynamic token and is not run.
- The suite signs with RS256, so the run sets `AllowRs256`, which is off by default.
