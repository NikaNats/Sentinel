# NikaNats.Sentinel

> Preview versions (`-preview.N`) have had no independent penetration test. Do not use them in production.

Session protection for ASP.NET Core APIs behind Keycloak. This package contains no code. It installs
[`NikaNats.Sentinel.AspNetCore`](https://www.nuget.org/packages/NikaNats.Sentinel.AspNetCore), which holds the middleware,
and the stores it needs.

```sh
dotnet add package NikaNats.Sentinel
```

See the [README](https://github.com/NikaNats/Sentinel#readme) for the three-line host setup, the
[consumer guide](https://github.com/NikaNats/Sentinel/blob/main/docs/nuget-adoption.md) for configuration and rollout, and
[why Sentinel](https://github.com/NikaNats/Sentinel/blob/main/docs/why-sentinel.md) for when not to use it.
