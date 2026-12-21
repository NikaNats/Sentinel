# NikaNats.Sentinel.Providers.Vault

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Configure a dedicated Vault client

Mount a short-lived service account token and restrict the Vault role to required paths. This example only checks client setup and makes no requests.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.Providers.Vault
```

```csharp
using System;
using Sentinel.Providers.Vault;
using Microsoft.Extensions.Logging.Abstractions;

using var client = new System.Net.Http.HttpClient();
var options = new VaultOptions("https://vault.example", "payments");
using var secrets = new VaultSecretProvider(options, client, NullLogger<VaultSecretProvider>.Instance);
if (client.BaseAddress?.Scheme != Uri.UriSchemeHttps) throw new InvalidOperationException();
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
