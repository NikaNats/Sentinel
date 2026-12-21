# NikaNats.Sentinel.DPoP

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Compute a proof key thumbprint

Use the proof validator and shared replay storage for authentication. A thumbprint alone only identifies the public key.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.DPoP
```

```csharp
using System;
using Sentinel.DPoP.Extensions;
using Sentinel.Security.Abstractions.DPoP;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;

using var provider = new ServiceCollection().AddSentinelDPoP(new ConfigurationManager()).BuildServiceProvider();
using var rsa = RSA.Create(2048);
var key = rsa.ExportParameters(false);
var n = System.Buffers.Text.Base64Url.EncodeToString(key.Modulus!);
using var jwk = JsonDocument.Parse($$"""{"kty":"RSA","e":"AQAB","n":"{{n}}"}""");
var thumbprint = provider.GetRequiredService<IDpopThumbprintComputer>().Compute(jwk.RootElement);
if (thumbprint.Length != 43) throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
