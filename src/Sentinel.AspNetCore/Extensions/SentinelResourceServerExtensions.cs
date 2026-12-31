using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Sentinel.AspNetCore.Authentication;
using Sentinel.DPoP.Extensions;
using Sentinel.Infrastructure.DependencyInjection;
using Sentinel.Redis;
using Sentinel.Redis.Extensions;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Diagnostics;

namespace Sentinel.AspNetCore.Extensions;

/// <summary>Configures a single-issuer DPoP resource server backed by Redis.</summary>
public static class SentinelResourceServerExtensions
{
    private const string MigrationBearerAttemptItemKey = "sentinel.migration.bearer_attempt";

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

        var allowUnboundBearer = false;
        var migrationValue = section.GetSection("Migration")["AllowUnboundBearer"];
        if (migrationValue is not null && !bool.TryParse(migrationValue, out allowUnboundBearer))
        {
            throw new InvalidOperationException("SNT009 Sentinel:Migration:AllowUnboundBearer must be true or false.");
        }

        var allowPolicyOverride = false;
        var overrideValue = section["AllowPolicyOverride"];
        if (overrideValue is not null && !bool.TryParse(overrideValue, out allowPolicyOverride))
        {
            throw new InvalidOperationException("SNT013 Sentinel:AllowPolicyOverride must be true or false.");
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
        services.AddSentinelLogoutTokenValidation();
        services.Configure<Sentinel.Infrastructure.Auth.LogoutTokenOptions>(options =>
            options.Audience = section.GetSection("Logout")["Audience"]);
        // Only the session-blacklist bridge: the endpoint that receives a back-channel logout needs it, while the
        // revocation and SSF bridges of AddSentinelHostBridges depend on services this host does not register.
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<Sentinel.Application.Common.Abstractions.ISessionBlacklistCache, SessionBlacklistCacheBridge>();
        services.PostConfigure<DPoPOptions>(options => options.RequireNonce = true);
        // Runs before the registrations below, so it sees what the application had set before AddSentinel.
        var earlier = new EarlierSetup { AllowPolicyOverride = allowPolicyOverride };
        services.AddSingleton(earlier);
        services.Configure<AuthenticationOptions>(options => earlier.OwnDefaultScheme =
            new[] { options.DefaultScheme, options.DefaultAuthenticateScheme, options.DefaultChallengeScheme }
                .Any(name => name is not null && name != JwtBearerDefaults.AuthenticationScheme));
        services.Configure<AuthorizationOptions>(options => earlier.OwnPolicies =
            options.FallbackPolicy is not null || options.DefaultPolicy.AuthenticationSchemes.Count != 0 ||
            options.DefaultPolicy.Requirements is not [DenyAnonymousAuthorizationRequirement]);

        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddSentinelJwtBearer(authority, audience, options =>
            {
                options.IncludeErrorDetails = false;
                options.Events.OnChallenge = context => SentinelJwtBearerEvents.OnChallengeAsync(context, "DPoP");
                var receive = options.Events.OnMessageReceived;
                options.Events.OnMessageReceived = context =>
                {
                    var headers = context.Request.Headers;
                    if (allowUnboundBearer && headers.Authorization.Count == 1 && headers["DPoP"].Count == 0 &&
                        headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                    {
                        // Migration mode: only Bearer requests without any DPoP header. The token is
                        // checked in OnTokenValidated, which refuses every token that carries a cnf claim.
                        var bearer = headers.Authorization.ToString()["Bearer ".Length..].Trim();
                        if (bearer.Length == 0)
                        {
                            context.NoResult();
                            return Task.CompletedTask;
                        }

                        context.Token = bearer;
                        context.HttpContext.Items[MigrationBearerAttemptItemKey] = true;
                        return Task.CompletedTask;
                    }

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

                var validated = options.Events.OnTokenValidated;
                options.Events.OnTokenValidated = async context =>
                {
                    if (!context.HttpContext.Items.ContainsKey(MigrationBearerAttemptItemKey))
                    {
                        await validated(context);
                        return;
                    }

                    // A sender-constrained token must never work as plain Bearer: that would undo DPoP.
                    var constrained = context.SecurityToken is not Microsoft.IdentityModel.JsonWebTokens.JsonWebToken jwt ||
                                      jwt.Claims.Any(c => c.Type == "cnf") ||
                                      context.Principal?.FindFirst("cnf") is not null;
                    if (constrained)
                    {
                        context.Fail(new SentinelTokenRejectedException("Sender-constrained tokens must be sent with DPoP."));
                        return;
                    }

                    await validated(context);
                    if (context.Result?.Failure is null)
                    {
                        context.HttpContext.Items[Sentinel.AspNetCore.Middleware.MtlsBindingMiddleware.UnboundBearerAcceptedItemKey] = true;
                        AuthTelemetry.UnboundBearerAccepted.Add(1);
                    }
                };
            });

        var policy = new AuthorizationPolicyBuilder()
            .RequireAuthenticatedUser()
            .AddRequirements(new SentinelSignInRequirement())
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

    private sealed class EarlierSetup
    {
        public bool AllowPolicyOverride { get; init; }

        public bool OwnDefaultScheme { get; set; }

        public bool OwnPolicies { get; set; }
    }

    /// <summary>A signed-in user with sub and sid. Its type also marks a policy as built on Sentinel's.</summary>
    private sealed class SentinelSignInRequirement
        : AuthorizationHandler<SentinelSignInRequirement>, IAuthorizationRequirement
    {
        protected override Task HandleRequirementAsync(AuthorizationHandlerContext context,
            SentinelSignInRequirement requirement)
        {
            if (!string.IsNullOrWhiteSpace(context.User.FindFirst("sub")?.Value) &&
                !string.IsNullOrWhiteSpace(context.User.FindFirst("sid")?.Value))
            {
                context.Succeed(requirement);
            }

            return Task.CompletedTask;
        }
    }

    private sealed class PipelineGuard(
        RedisOptions redis,
        IEnumerable<IValidateOptions<RedisOptions>> validators,
        IOptions<AuthenticationOptions> authentication,
        IOptions<AuthorizationOptions> authorization,
        EarlierSetup earlier)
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

            RequireOwnBearerScheme();
            RequireSentinelDefaults();
            next(app);
        };

        // Without these two checks the conflict is silent: the application's users get 403 everywhere, or
        // endpoints stop requiring a Sentinel token.
        private void RequireSentinelDefaults()
        {
            var schemes = authentication.Value;
            if (earlier.OwnDefaultScheme ||
                (schemes.DefaultAuthenticateScheme ?? schemes.DefaultScheme) != JwtBearerDefaults.AuthenticationScheme ||
                (schemes.DefaultChallengeScheme ?? schemes.DefaultScheme) != JwtBearerDefaults.AuthenticationScheme)
            {
                throw new InvalidOperationException(
                    "SNT011 The application sets its own default authentication scheme. Sentinel's scheme must stay " +
                    "the default: remove that setting and name your scheme in the policies that use it.");
            }

            var policies = authorization.Value;
            if (!earlier.AllowPolicyOverride &&
                (earlier.OwnPolicies || !RequiresSignIn(policies.DefaultPolicy) || !RequiresSignIn(policies.FallbackPolicy)))
            {
                throw new InvalidOperationException(
                    "SNT012 The application sets its own default or fallback authorization policy, which replaces " +
                    "Sentinel's or is replaced by it. Use named policies, or extend Sentinel's policy with Combine " +
                    "after AddSentinel. Set Sentinel:AllowPolicyOverride=true only if the replacement is intended.");
            }

            static bool RequiresSignIn(AuthorizationPolicy? policy) =>
                policy?.Requirements.OfType<SentinelSignInRequirement>().Any() == true;
        }

        // The framework's own error names the scheme but not who took it. Building the options here also moves
        // the failure from the first request to startup.
        private void RequireOwnBearerScheme()
        {
            try
            {
                _ = authentication.Value;
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains(
                "Scheme already exists: " + JwtBearerDefaults.AuthenticationScheme, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "SNT010 AddSentinel registers the authentication scheme 'Bearer', and the application already " +
                    "has a handler with that name. Give yours its own name, for example AddJwtBearer(\"Partner\", ...), " +
                    "and name it in the policies that use it, or remove it if Sentinel replaces it.", ex);
            }
        }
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
