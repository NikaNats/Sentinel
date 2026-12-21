# NikaNats.Sentinel.Keycloak

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Resolve realm endpoints

Configure a trusted HTTPS authority and pin the expected issuer. Reject malformed authorities before acquiring credentials.

Single-session revocation verifies membership in the subject's active sessions before requesting deletion. The service account needs permission to list those sessions. A failed lookup denies revocation.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Keycloak
```

```csharp
using System;
using Sentinel.Keycloak;

if (!KeycloakAuthorityEndpoints.TryBuild("https://id.example/realms/demo", out var token, out _) ||
    !token.AbsolutePath.EndsWith("/protocol/openid-connect/token") ||
    KeycloakAuthorityEndpoints.TryBuild("invalid", out _, out _))
    throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
