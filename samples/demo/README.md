# A disposable sender-constrained API

From a trusted checkout with the pinned .NET SDK, Docker Compose v2 (Linux containers), Python 3.10+, OpenSSL and NuGet.org connectivity, run

```sh
python samples/demo/run.py
```

On Windows Git for Windows can supply OpenSSL. To use a previously built directory of all 15 matching packages, append the directory path. The launcher uses a private template hive and package cache, builds two clean consumers, imports a Keycloak realm and runs an HTTPS client. Expect "Verified Keycloak DPoP token, Bearer rejection and protected API response." The command fails on an unexpected status. Docker exposes no host ports. The disposable CA is trusted only in the demo containers. The client signs the token request, checks token type and signs a GET with the same ephemeral key. DpopGet handles one API nonce challenge. This service-account example uses Keycloak's sessionful client credentials setting for sid. The demo also verifies legacy JWT migration, a synthetic authorization code login with PKCE, and DPoP refresh. See the [packaged template](../../templates/README.md) for the standalone Compose project.

The demo uses Keycloak development mode, temporary local files and synthetic credentials. Do not add real credentials. On interruption inspect `docker compose ls` for the unique demo project. Normal exit removes the project, volumes and temporary directory.

## Create an application outside this checkout

```sh
dotnet new install ./templates/api
dotnet new sentinel-api -n OrdersApi -o ../OrdersApi --packageVersion 1.0.0
```

Select a version available in your trusted feed and use [source mapping and locked restore](../../docs/nuget-adoption.md). The template requires a real issuer and secrets. No placeholder password or private key is included.

| Profile | Configuration and migration |
|---|---|
| Isolated demo | Run the command above. All keys and the Redis password are generated per run. |
| Single issuer | Set Sentinel__Authority to the exact HTTPS issuer, Sentinel__Audience to the API identifier, Sentinel__Redis__EndPoint to a TLS hostname and port, Sentinel__Redis__KeyPrefix to a deployment-specific namespace. Supply Sentinel__Redis__Password and Sentinel__PrivacyPepper from your secret manager. Use the same random 32-byte Base64 pepper across replicas. |
| Existing Bearer API | Create a separate deployment and endpoint for proof-capable clients. Keep the old endpoint isolated with its original authorization policies. Do not let the new endpoint fall back to Bearer. Compare route permissions, issuer, audience, tenant isolation and session revocation. Migrate a client cohort only after negative tests pass. Retire the previous endpoint after client cutover. |

For a missing sid inspect Keycloak client session settings. For 401 verify audience, PS256/ES256, clock, cnf.jkt, acr and the external method and URL. For 503 check Redis connectivity and certificate trust before restoring traffic. Never log tokens, proofs or client credentials. See the [operations guide](../../docs/nuget-adoption.md) for rollback and proxy requirements.
