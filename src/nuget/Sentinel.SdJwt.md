# NikaNats.Sentinel.SdJwt

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Configure holder binding

Register a trusted issuer token validator before resolving the presenter. Verify the audience and transaction nonce on every presentation.

The presenter projects root disclosures into a flat claims identity. Nested digests do not grant root claims. Values absent from the issuer digest list are ignored. Duplicate disclosures, conflicting claim names and malformed signed disclosures fail verification. An explicit expected nonce is always checked.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.SdJwt
```

```csharp
using System;
using Sentinel.SdJwt;
using Sentinel.SdJwt.Extensions;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddSdJwtPresentation(o => o.KeyBindingMaxAgeSeconds = 30);
using var provider = services.BuildServiceProvider();
var policy = provider.GetRequiredService<SdJwtVerificationOptions>();
if (!policy.RequireKeyBindingNonce || policy.KeyBindingMaxAgeSeconds != 30)
    throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
