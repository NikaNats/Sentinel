# NikaNats.Sentinel.EntityFrameworkCore

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

## Inspect the PostgreSQL schema offline

Use the design factory only for schema tooling. Review migrations before applying them with a separate deployment identity.

Create a .NET 10 or .NET 11 console project, install the package and replace `Program.cs` with the example below.

```sh
dotnet add package NikaNats.Sentinel.EntityFrameworkCore
```

```csharp
using System;
using Sentinel.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

using var db = new DesignTimeSecurityDbContextFactory().CreateDbContext([]);
if (!db.Database.GenerateCreateScript().Contains("CREATE TABLE"))
    throw new InvalidOperationException("Missing security schema");
```

Run `dotnet run` to check the example. Use the same release version for all Sentinel packages.

[Integration and troubleshooting](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) | [Production rollout](https://github.com/NikaNats/Sentinel/blob/main/docs/production-rollout.md)
