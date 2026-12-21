# NikaNats.Sentinel.Security.Abstractions

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Identify an idempotency lease

Keep the owner identity for completion and release. Use a shared atomic store and scope request keys to the authenticated caller.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Security.Abstractions
```

```csharp
using System;
using Sentinel.Security.Abstractions.Idempotency;

var first = new IdempotencyLease("operation", "digest");
var retry = new IdempotencyLease("operation", "digest");
if (first.Owner == retry.Owner) throw new InvalidOperationException();
try {
    _ = new IdempotencyLease("operation", "bad:digest");
    throw new InvalidOperationException("Accepted an invalid fingerprint");
} catch (ArgumentException) { }
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
