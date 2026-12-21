# NikaNats.Sentinel.Domain

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Describe a constrained permission

Use typed authorization details after authenticating the issuer. Enforce the actions against the actual operation.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Domain
```

```csharp
using System;
using Sentinel.Domain.Auth.Rar;

var grant = new AuthorizationDetail("records", Actions: ["read"]);
if (grant.Actions is not ["read"]) throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
