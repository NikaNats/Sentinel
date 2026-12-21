# NikaNats.Sentinel.Security.Diagnostics

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Handle missing client addresses

Install the privacy hasher and configure trusted forwarding proxies in the host. Never substitute a raw address in telemetry.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Security.Diagnostics
```

```csharp
using System;
using Sentinel.Security.Diagnostics;
using Microsoft.AspNetCore.Http;

var context = new DefaultHttpContext();
if (SecurityContextHasher.HashIp(context) != "unknown") throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
