using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sentinel.AspNetCore.Authentication;
using Sentinel.DPoP.Extensions;
using Sentinel.Redis;
using Sentinel.Redis.Extensions;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Diagnostics;

namespace Sentinel.AspNetCore.Extensions;

/// <summary>Configures a single-issuer DPoP resource server backed by Redis.</summary>
public static class SentinelResourceServerExtensions
{
    /// <summary>Registers authentication, authorization and shared replay and revocation stores.</summary>
    public static WebApplicationBuilder AddSentinel(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var services = builder.Services;
        if (services.Any(d => d.ServiceType == typeof(PipelineGuard)))
        {
            return builder;
        }

        var section = builder.Configuration.GetSection("Sentinel");
        var authority = Required(section, "Authority");
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var issuer) ||
            issuer.Scheme != Uri.UriSchemeHttps || issuer.UserInfo.Length != 0 ||
            issuer.Query.Length != 0 || issuer.Fragment.Length != 0 || authority.Any(char.IsWhiteSpace))
        {
            throw new InvalidOperationException("SNT001 Sentinel:Authority must be an HTTPS issuer without credentials, query or fragment.");
        }

        var audience = Required(section, "Audience");
        if (audience.Any(char.IsWhiteSpace) || audience.Any(char.IsControl))
        {
            throw new InvalidOperationException("SNT002 Sentinel:Audience must be one exact resource identifier without whitespace or control characters.");
        }

        var redis = section.GetSection("Redis");
        if (Required(redis, "EndPoint").Split(',').Any(endpoint =>
                endpoint.Any(char.IsWhiteSpace) || endpoint.EndsWith(':') ||
                endpoint.IndexOfAny(['=', '@', '/', '\\', '?', '#', '%']) >= 0 ||
                !Uri.TryCreate($"redis://{endpoint}", UriKind.Absolute, out var address) ||
                address.HostNameType is UriHostNameType.Unknown or UriHostNameType.Basic || address.Port == 0))
        {
            throw new InvalidOperationException("SNT003 Sentinel:Redis:EndPoint requires comma-separated hosts with optional ports from 1 to 65535. Put credentials in Sentinel:Redis:Password.");
        }

        _ = Required(redis, "Password");
        if (!bool.TryParse(redis["UseSsl"], out var tls) || !tls)
        {
            throw new InvalidOperationException("SNT004 Sentinel:Redis:UseSsl must be true.");
        }

        services.AddSingleton<IPrivacyKeyManager>(new PrivacyKey(Required(section, "PrivacyPepper")));
        services.AddSingleton<IPrivacyPreservingHasher, PrivacyPreservingHasher>();
        services.AddRedisSecurityCaches(redis);
        services.AddSentinelDPoP(builder.Configuration);
        services.AddSentinelAspNetCore().AddAll().ConfigureAcrRanking();
        services.PostConfigure<DPoPOptions>(options => options.RequireNonce = true);
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddSentinelJwtBearer(authority, audience, options =>
            {
                options.IncludeErrorDetails = false;
                options.Events.OnChallenge = context => SentinelJwtBearerEvents.OnChallengeAsync(context, "DPoP");
                var receive = options.Events.OnMessageReceived;
                options.Events.OnMessageReceived = context =>
                {
                    if (!context.HttpContext.Items.ContainsKey("dpop.jkt") ||
                        context.Request.Headers.Authorization.Count != 1 ||
                        !context.Request.Headers.Authorization.ToString().StartsWith("DPoP ", StringComparison.OrdinalIgnoreCase) ||
                        context.Request.Headers["DPoP"].Count != 1)
                    {
                        context.NoResult();
                        return Task.CompletedTask;
                    }

                    return receive(context);
                };
            });

        var policy = new AuthorizationPolicyBuilder()
            .RequireAuthenticatedUser()
            .RequireAssertion(context => !string.IsNullOrWhiteSpace(context.User.FindFirst("sub")?.Value) &&
                                         !string.IsNullOrWhiteSpace(context.User.FindFirst("sid")?.Value))
            .RequireClaim("acr")
            .Build();
        services.AddAuthorizationBuilder().SetDefaultPolicy(policy).SetFallbackPolicy(policy);
        services.AddSingleton<PipelineGuard>();
        services.AddSingleton<IStartupFilter>(sp => sp.GetRequiredService<PipelineGuard>());
        return builder;
    }

    /// <summary>Call after trusted forwarded headers and before mapping protected endpoints.</summary>
    public static WebApplication UseSentinel(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var guard = app.Services.GetService<PipelineGuard>()
            ?? throw new InvalidOperationException("SNT005 Call builder.AddSentinel() before building the host.");
        if (guard.Installed)
        {
            return app;
        }

        app.Use(async (context, next) =>
        {
            if (!context.Request.IsHttps)
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }

            await next(context);
        });
        app.UseSentinelPreAuthenticationSecurity();
        app.UseAuthentication();
        app.UseSentinelPostAuthenticationSecurity();
        app.UseAuthorization();
        guard.Installed = true;
        return app;
    }

    private static string Required(IConfigurationSection section, string key) =>
        !string.IsNullOrWhiteSpace(section[key]) ? section[key]!
            : throw new InvalidOperationException($"SNT006 Missing required configuration '{section.Path}:{key}'.");

    private sealed class PipelineGuard(RedisOptions redis, IEnumerable<IValidateOptions<RedisOptions>> validators)
        : IStartupFilter
    {
        public bool Installed { get; set; }

        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            if (!Installed)
            {
                throw new InvalidOperationException("SNT007 Call app.UseSentinel() before starting the host.");
            }

            foreach (var validator in validators)
            {
                var result = validator.Validate(Microsoft.Extensions.Options.Options.DefaultName, redis);
                if (result.Failed)
                {
                    throw new OptionsValidationException(Microsoft.Extensions.Options.Options.DefaultName, typeof(RedisOptions), result.Failures);
                }
            }

            next(app);
        };
    }

    private sealed class PrivacyKey : IPrivacyKeyManager
    {
        private readonly byte[] _bytes = new byte[32];

        public PrivacyKey(string encoded)
        {
            if (!Convert.TryFromBase64String(encoded, _bytes, out var count) || count != _bytes.Length ||
                CryptographicOperations.FixedTimeEquals(_bytes, new byte[32]))
            {
                throw new InvalidOperationException("SNT008 Sentinel:PrivacyPepper must contain a random 32-byte key in Base64.");
            }
        }

        public ReadOnlySpan<byte> GetMasterPepper() => _bytes;
    }
}
