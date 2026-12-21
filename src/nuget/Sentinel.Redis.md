# NikaNats.Sentinel.Redis

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Configure shared security caches

Provision authenticated TLS and separate prefixes per deployment. Verify connectivity and replay rejection across replicas before admitting traffic.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Redis
```

```csharp
using System;
using Sentinel.Redis;
using Sentinel.Redis.Extensions;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddRedisSecurityCaches(o => {
    o.EndPoint = "cache.example:6380";
    o.UseSsl = true;
    o.KeyPrefix = "payments:";
});
using var provider = services.BuildServiceProvider();
var cache = provider.GetRequiredService<RedisOptions>();
if (!cache.UseSsl || cache.KeyPrefix != "payments:") throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
