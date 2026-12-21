# NikaNats.Sentinel.Infrastructure

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Resolve envelope encryption

The example generates a disposable key for one process. Store versioned keys in a secret manager and retain old keys for decryption during rotation.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Infrastructure
```

```csharp
using System;
using Sentinel.Infrastructure.DependencyInjection;
using Sentinel.Application.Common.Abstractions;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;

var config = new ConfigurationManager();
config["Cryptography:ActiveKeyId"] = "test";
config["Cryptography:KeyRing:test"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
var services = new ServiceCollection();
services.AddSentinelCore(config);
using var provider = services.BuildServiceProvider();
var crypto = provider.GetRequiredService<IEnvelopeEncryptionService>();
if (!ReferenceEquals(crypto, provider.GetRequiredService<IEncryptionService>()) ||
    crypto.Decrypt(crypto.Encrypt("example")) != "example") throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
