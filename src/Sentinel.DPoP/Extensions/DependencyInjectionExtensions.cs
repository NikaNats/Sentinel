using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sentinel.Security.Abstractions.Options;

namespace Sentinel.DPoP.Extensions;

/// <summary>
///     Dependency injection extensions for Sentinel.DPoP module.
/// </summary>
public static class DependencyInjectionExtensions
{
    /// <summary>
    ///     Registers DPoP-related services in the dependency injection container.
    /// </summary>
    /// <remarks>
    ///     ✅ FIX: Transient registration prevents Captive Dependency.
    ///     If IJtiReplayCache is Scoped (e.g., EF Core DbContext), Singleton would capture it globally,
    ///     causing DbContext concurrency exceptions in production.
    ///     IMPORTANT: The consumer MUST register an implementation of <see cref="IJtiReplayCache" />
    ///     prior to calling this method. Failure to do so will result in a DI resolution exception at runtime.
    /// </remarks>
    public static IServiceCollection AddSentinelDPoP(this IServiceCollection services, IConfiguration configuration)
    {
        var section = configuration.GetSection(DPoPOptions.SectionName);
        services.Configure<DPoPOptions>(options => section.Bind(options));
        services.AddSingleton(sp => sp.GetRequiredService<IOptions<DPoPOptions>>().Value);

        services.AddTransient<IDpopThumbprintComputer, DpopThumbprintComputer>();
        services.AddTransient<IDpopProofValidator, DpopProofValidator>();

        return services;
    }
}
