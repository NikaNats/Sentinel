# NikaNats.Sentinel.SSF

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Check event retention

Configure a trusted SET validator and shared replay cache. Align revocation retention with the longest session lifetime.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.SSF
```

```csharp
using System;
using Sentinel.SSF;

var policy = new SsfProcessingOptions();
if (policy.SessionRevocationTtlSeconds < TimeSpan.FromHours(8).TotalSeconds ||
    policy.MaxEventAgeSeconds > 300) throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
