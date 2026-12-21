# NikaNats.Sentinel.Session

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Validate session lifetime

Keep proof binding enabled and retain revocation records through the maximum accepted session lifetime.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Session
```

```csharp
using System;
using Sentinel.Session;

var validator = new SessionManagementOptionsValidator();
var policy = new SessionManagementOptions();
if (!policy.RequireDpopBinding || validator.Validate(null, policy).Failed)
    throw new InvalidOperationException();
policy.SessionMaxLifetime = TimeSpan.Zero;
if (!validator.Validate(null, policy).Failed) throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
