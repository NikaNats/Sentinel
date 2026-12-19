# Sentinel API

Install the matching NikaNats.Sentinel.Templates package from your trusted feed and run
`dotnet new sentinel-api -n MySecureApi`. In the generated directory run
`docker compose up --build` with Linux containers. Wait for the client to verify
the protected endpoint, authorization code and refresh. Stop with Ctrl+C and run
`docker compose down -v` before a fresh run. This removes disposable credentials.
No host ports are exposed. The synthetic user agent submits Keycloak's own test
form on an internal network. Never automate a real user's password this way.
Use a system browser and your platform OAuth library in production.

## Profiles

* Testing uses Compose, isolated TLS, Keycloak development mode and fresh keys.
* Development uses an external development issuer. Set Sentinel__Authority,
  Sentinel__Audience, Sentinel__Redis__EndPoint, Sentinel__Redis__KeyPrefix,
  Sentinel__Redis__Password and Sentinel__PrivacyPepper. Use a private secret store.
* Production requires a trusted HTTPS issuer, TLS Redis, a unique key namespace,
  a shared random 32-byte Base64 pepper and a secret manager. Commit the
  reviewed packages.lock.json and restore with --locked-mode. Keep demo files
  out of deployment. Preserve the public URL and method when configuring a proxy.

SNT001 indicates an invalid HTTPS issuer, SNT002 an invalid audience, SNT003
an invalid Redis endpoint, SNT004 disabled TLS and SNT005 missing registration.
For 401 check the audience, sid, acr, DPoP key and URL. For 503 verify Redis
and TLS health. Never log tokens, proofs or credentials.

SNT006 identifies a missing value, SNT007 missing middleware and SNT008 a malformed pepper.

For a staged JWT migration, run the client against this demo first. It validates
an ordinary PS256 token using the old issuer and audience rules and confirms
that the same token gets 401 on the new API. Keep old routes on the old host,
port business authorization policies explicitly, compare allowed and denied
requests for each role, and migrate one client group at a time. Roll back
routing only for old clients. Never enable a Bearer fallback on protected routes.
