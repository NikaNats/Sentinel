# End one session, keep the others

One scenario: an administrator ends one of a user's two sessions. The old token of that session is refused on all
three API replicas. The same user's other session and another user keep working.

**Preview.** This example builds Sentinel from this checkout. It is a disposable test environment, not a
deployment template.

## Run it

Needs the .NET 11 SDK, Docker Compose v2 (Linux containers), OpenSSL, Python 3 and access to NuGet.org.

```sh
python samples/Sentinel.Sample.SessionRevocation/run.py           # start Keycloak, Redis and three replicas, run the scenario
python samples/Sentinel.Sample.SessionRevocation/run.py scenario  # run the scenario again
python samples/Sentinel.Sample.SessionRevocation/run.py down      # remove everything
```

After the two settings it depends on, the output ends like this:

```text
Before    api1  api2  api3
  A1       200   200   200
  A2       200   200   200
  B        200   200   200

The administrator ended session A1.

After     api1  api2  api3
  A1       401   401   401
  A2       200   200   200
  B        200   200   200
```

A1's token has not expired at this point. Only the revocation refuses it.

## What the API contains

[Api/Program.cs](Api/Program.cs) is the whole application: `AddSentinel()`, `UseSentinel()`, one protected route and
`MapSentinelBackchannelLogout()`. The client that signs in and calls the API is
[Client/Program.cs](Client/Program.cs). It is a test client, not an example of production code.

## Two limits to copy into your own setup

1. **"Backchannel logout session required" must be On** for the Keycloak client that signs the user in. When it is
   Off, ending one session ends all of that user's sessions. When it is On, end sessions one by one: in Keycloak
   26.6.4 the "Logout user" action sends a logout for only one of them
   ([keycloak#22914](https://github.com/keycloak/keycloak/issues/22914),
   [keycloak#27359](https://github.com/keycloak/keycloak/issues/27359)).
2. **Audience.** Keycloak addresses the logout token to the client that signed the user in, here `browser`. The
   access tokens are for `api`. When the two differ, set `Sentinel:Logout:Audience` to the client ID. Sentinel
   does not accept a logout token for any other audience.

## What the promise is, and where it stops

The promise starts when an API replica receives the logout and stores it in the shared Redis. A logout that never
arrives is lost: see [missed logouts and outages](../../docs/nuget-adoption.md#missed-logouts-and-outages).
This run uses one Redis with an append-only file. It does not test a managed Redis failover.
