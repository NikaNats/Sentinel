# Local demo without Docker

Needs only the pinned .NET SDK:

```sh
dotnet run --project samples/Sentinel.Sample.LocalDemo
```

One process starts a protected HTTPS API with the same `AddSentinel()` and `UseSentinel()` calls a real service uses, then calls it as the token's owner and as an attacker:

```text
ok   401  no token
ok   401  stolen token sent as Bearer
ok   401  stolen token, attacker's own key
ok   200  token with its owner's key
ok   200  fresh proof
ok   401  the same proof sent again
ok   401  token issued for another API
ok   401  valid token after logout
```

Each rejection also prints the `WWW-Authenticate` reason. The exit code is 1 if any answer differs.

**Do not copy the stand-ins into a service.** The demo signs its own tokens and replaces the Redis stores with in-process ones (`InMemoryStores.cs`). With those, a second instance would accept a replayed proof and a restart would forget every revocation. For a real identity provider and Redis run the [Keycloak demo](../demo/README.md).
