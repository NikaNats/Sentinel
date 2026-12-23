using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.Application.Common.Abstractions;
using Sentinel.DPoP.Extensions;
using Sentinel.Infrastructure.Auth;
using Sentinel.Infrastructure.Cryptography;
using Sentinel.Infrastructure.Notifications;
using Sentinel.Security.Abstractions.DependencyInjection;
using Sentinel.Security.Abstractions.Security;
using Sentinel.Security.Diagnostics;
using Sentinel.Security.Diagnostics.Extensions;

namespace Sentinel.Infrastructure.DependencyInjection;

// Temporary implementation until real builder exists
public sealed class SentinelSecurityBuilder(IServiceCollection services) : ISentinelSecurityBuilder
{
    public IServiceCollection Services { get; } = services;
}

public static class SentinelModuleBuilderExtensions
{
    /// <summary>
    ///     Registers the validator that checks OpenID Connect back-channel logout tokens against the JwtBearer
    ///     issuer, audience and signing keys. Safe to call more than once.
    /// </summary>
    public static IServiceCollection AddSentinelLogoutTokenValidation(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<ILogoutTokenValidator, LogoutTokenValidator>();
        return services;
    }

    public static ISentinelSecurityBuilder AddSentinelCore(this IServiceCollection services,
        IConfiguration configuration)
    {
        _ = services.AddOptions<CryptographyOptions>()
            .Bind(configuration.GetSection(CryptographyOptions.SectionName))
            .Validate(opts =>
            {
                if (string.IsNullOrWhiteSpace(opts.ActiveKeyId))
                {
                    return false;
                }

                return opts.KeyRing.ContainsKey(opts.ActiveKeyId);
            }, "Cryptography:ActiveKeyId must reference an existing key in Cryptography:KeyRing.")
            .Validate(opts =>
            {
                foreach (var (keyId, base64Key) in opts.KeyRing)
                {
                    try
                    {
                        var keyBytes = Convert.FromBase64String(base64Key);
                        if (keyBytes.Length != 32)
                        {
                            return false;
                        }
                    }
#pragma warning disable CA1031
                    catch
                    {
                        return false;
                    }
#pragma warning restore CA1031
                }
                return true;
            }, "All keys in Cryptography:KeyRing must be exactly 32 bytes (AES-256) when base64-decoded.")
            .ValidateOnStart();

        _ = services.Configure<RegistrationOptions>(configuration.GetSection("Registration"));

        services.AddSingleton<AesGcmEncryptionService>();
        services.AddSingleton<IEncryptionService>(sp => sp.GetRequiredService<AesGcmEncryptionService>());

        _ = services.AddSingleton<IEnvelopeEncryptionService>(sp =>
            sp.GetRequiredService<AesGcmEncryptionService>());

        _ = services.AddSentinelLogoutTokenValidation();

        services.TryAddSingleton<IPrivacyPreservingHasher>(sp =>
            sp.GetService<IHostEnvironment>()?.IsProduction() == true
                ? throw new InvalidOperationException("Production requires PrivacyPreservingHasher and an IPrivacyKeyManager.")
                : new BypassPrivacyPreservingHasher());

        _ = services.AddSingleton<ISecurityEventEmitter, SecurityEventEmitter>();
        services.TryAddScoped<TokenValidationService>();

        return new SentinelSecurityBuilder(services);
    }

    public static ISentinelSecurityBuilder AddDPoP(this ISentinelSecurityBuilder builder,
        IConfiguration? configuration = null)
    {
        if (configuration != null)
        {
            _ = builder.Services.AddSentinelDPoP(configuration);
        }

        return builder;
    }

    public static ISentinelSecurityBuilder AddNotificationsModule(this ISentinelSecurityBuilder builder,
        IConfiguration configuration)
    {
        _ = configuration;
        builder.Services.TryAddSingleton<INotificationService, LoggingNotificationService>();
        builder.Services.TryAddSingleton<IEmailService, LoggingEmailService>();
        return builder;
    }

    public static ISentinelSecurityBuilder AddTelemetry(this ISentinelSecurityBuilder builder) =>
        builder.AddSecurityTelemetry();
}

/// <summary>
///     Bypass Privacy Hasher for Local/Testing environments.
///     Avoids resolving Vault-related services when Vault hardening is skipped.
/// </summary>
internal sealed class BypassPrivacyPreservingHasher : IPrivacyPreservingHasher
{
    public string HashIpAddress(IPAddress ipAddress) => ipAddress.ToString();
    public string Hash(string value) => value;
}
