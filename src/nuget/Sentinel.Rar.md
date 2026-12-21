# NikaNats.Sentinel.Rar

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Select a financial authorization matcher

Require the matcher to validate the signed grant against the exact payment payload. Deny unsupported grant types.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Rar
```

```csharp
using System;
using Sentinel.RAR;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Logging.Abstractions;

var matcher = new FinancialAuthorizationMatcher(Options.Create(new RarValidationOptions()),
    NullLogger<FinancialAuthorizationMatcher>.Instance);
if (matcher.GetSupportWeight("urn:sentinel:finance:transfer") <= 0 ||
    matcher.GetSupportWeight("unknown") != 0) throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
