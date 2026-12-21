# NikaNats.Sentinel.Application

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Bind an authorization policy

Pass host configuration to the registration overload. Match the required ACR to the issuer policy and enforce authorization on the endpoint.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Application
```

```csharp
using System;
using Sentinel.Application.DependencyInjection;
using Sentinel.Application.Auth.Options;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;

var config = new ConfigurationManager();
config["Sentinel:SecurityLevels:RequiredAcr"] = "high";
using var provider = new ServiceCollection().AddApplicationLayer(config).BuildServiceProvider();
if (provider.GetRequiredService<IOptions<SecurityLevelOptions>>().Value.RequiredAcr != "high")
    throw new InvalidOperationException("ACR configuration was ignored");
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
