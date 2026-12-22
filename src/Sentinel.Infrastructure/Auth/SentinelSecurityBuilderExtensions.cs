using Microsoft.Extensions.DependencyInjection;
using Sentinel.Infrastructure.DependencyInjection;
using Sentinel.Security.Abstractions.DependencyInjection;

namespace Sentinel.Infrastructure.Auth;

public sealed class SentinelSecurityOptions
{
    public string Authority { get; set; } = string.Empty;
}

public static class SentinelSecurityBuilderExtensions
{
    public static ISentinelSecurityBuilder AddSentinelSecurity(this IServiceCollection services,
        Action<SentinelSecurityOptions> configure)
    {
        _ = services.Configure(configure);
        return new SentinelSecurityBuilder(services);
    }
}
