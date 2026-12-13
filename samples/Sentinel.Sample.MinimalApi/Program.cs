using System.Diagnostics;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Scalar.AspNetCore;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.Application.Auth.Models;
using Sentinel.Application.DependencyInjection;
using Sentinel.AspNetCore.Authentication;
using Sentinel.AspNetCore.Endpoints;
using Sentinel.AspNetCore.Extensions;
using Sentinel.AspNetCore.Infrastructure;
using Sentinel.Infrastructure.Auth;
using Sentinel.Infrastructure.DependencyInjection;
using Sentinel.Keycloak.Extensions;
using Sentinel.Keycloak.Services;
using Sentinel.Security.Diagnostics;
using Sentinel.RAR.Extensions;
using Sentinel.Redis.Extensions;
using Sentinel.Sample.MinimalApi;
using Sentinel.Sample.MinimalApi.Endpoints;
using Sentinel.SdJwt;
using Sentinel.Security.Abstractions.Identity;
using Sentinel.Security.Abstractions.SSF;
using IPNetwork = System.Net.IPNetwork;
using ISsfEventProcessor = Sentinel.Security.Abstractions.SSF.ISsfEventProcessor;
using JsonOptions = Microsoft.AspNetCore.Http.Json.JsonOptions;

var builder = WebApplication.CreateBuilder(args);

var keycloakSection = builder.Configuration.GetSection("Keycloak");
var isDevelopment = builder.Environment.IsDevelopment();
var localCaPath = builder.Configuration["Security:TrustedRootCaPath"];
var testPublicKey = builder.Configuration["Security:TestPublicKey"];

if (isDevelopment)
{
    builder.Services.Configure<KestrelServerOptions>(options =>
    {
        options.ConfigureHttpsDefaults(httpsOptions =>
        {
            httpsOptions.ClientCertificateMode = ClientCertificateMode.DelayCertificate;
        });
    });
}

builder.WebHost.ConfigureKestrel(options =>
{
    if (isDevelopment)
    {
        options.ConfigureHttpsDefaults(httpsConnectionAdapterOptions =>
        {
            httpsConnectionAdapterOptions.ClientCertificateMode = ClientCertificateMode.DelayCertificate;
        });
    }

    options.Limits.MaxConcurrentConnections = 10000;
    options.Limits.MaxConcurrentUpgradedConnections = 10000;
    options.Limits.MaxRequestBodySize = 10 * 1024;
    options.Limits.MinRequestBodyDataRate = new MinDataRate(100, TimeSpan.FromSeconds(10));
    options.Limits.MinResponseDataRate = new MinDataRate(100, TimeSpan.FromSeconds(10));
    options.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(2);
});

if (builder.Configuration.GetSection("Kestrel:CertificateReloader:Path").Exists())
{
    builder.Services.AddKestrelCertificateReloader(builder.Configuration);
    builder.WebHost.UseKestrelCertificateReloader();
}

builder.Services.AddOpenApi();

var otlpEndpoint = builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"];

builder.Services.AddOpenTelemetry()
    .ConfigureResource(resource => resource
        .AddService(serviceName: builder.Configuration["OTEL_SERVICE_NAME"] ?? "sentinel-api")
        .AddAttributes(new Dictionary<string, object>
        {
            ["deployment.environment"] = builder.Environment.EnvironmentName,
            ["service.version"] = typeof(Program).Assembly.GetName().Version?.ToString() ?? "unknown"
        }))
    .WithMetrics(metrics => metrics
        .AddMeter(AuthTelemetry.MeterName)
        .AddPrometheusExporter()
        // Metrics MUST also flow via OTLP: the Layer-2 gate evaluates the
        // collector-fanned series in Prometheus (alerts.yml), and the direct
        // scrape endpoint alone does not feed them. Mirrors the tracing setup.
        .AddOtlpExporter(options =>
        {
            if (!string.IsNullOrWhiteSpace(otlpEndpoint))
            {
                options.Endpoint = new Uri(otlpEndpoint);
            }
        }))
    .WithTracing(tracing => tracing
        .AddSource(AuthTelemetry.SourceName)
        .AddAspNetCoreInstrumentation()
        .AddOtlpExporter(options =>
        {
            if (!string.IsNullOrWhiteSpace(otlpEndpoint))
            {
                options.Endpoint = new Uri(otlpEndpoint);
            }
        }))
    .WithLogging(logging =>
    {
        if (!string.IsNullOrWhiteSpace(otlpEndpoint))
        {
            logging.AddOtlpExporter(options =>
            {
                options.Endpoint = new Uri(otlpEndpoint);
            });
        }
    }, options =>
    {
        options.IncludeFormattedMessage = true;
        options.IncludeScopes = true;
    });

var allowedCorsOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [];
if (allowedCorsOrigins.Length > 0)
{
    builder.Services.AddCors(options =>
    {
        options.AddDefaultPolicy(policy => policy
            .WithOrigins(allowedCorsOrigins)
            .WithMethods("GET", "POST", "PUT", "PATCH", "DELETE")
            .WithHeaders("Authorization", "DPoP", "Content-Type", "Idempotency-Key", "SSF-Auth-Token")
            .WithExposedHeaders("DPoP-Nonce", "WWW-Authenticate"));
    });
}

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    options.ForwardLimit = 2;
    var trustedProxies = builder.Configuration.GetSection("Sentinel:Mtls:TrustedProxies").Get<string[]>() ??
                         ["127.0.0.1/32", "::1/128"];
    foreach (var cidr in trustedProxies)
    {
        if (IPNetwork.TryParse(cidr, out var network))
        {
            options.KnownIPNetworks.Add(network);
        }
    }
});

builder.Services.Configure<JsonOptions>(options =>
{
    options.SerializerOptions.Encoder = JavaScriptEncoder.Default;
    options.SerializerOptions.TypeInfoResolverChain.Insert(0, SampleJsonContext.Default);
});

#pragma warning disable CA2000
X509Certificate2? trustedCa = null;
if (!string.IsNullOrWhiteSpace(localCaPath) && File.Exists(localCaPath))
{
    var pem = File.ReadAllText(localCaPath);
    var certStart = pem.IndexOf("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal);
    var certEnd = pem.IndexOf("-----END CERTIFICATE-----", StringComparison.Ordinal);
    if (certStart >= 0 && certEnd >= 0)
    {
        var headerLen = "-----BEGIN CERTIFICATE-----".Length;
        var base64 = pem.Substring(certStart + headerLen, certEnd - certStart - headerLen);
        base64 = Regex.Replace(base64, @"\s+", "");
        var derBytes = Convert.FromBase64String(base64);
        trustedCa = X509CertificateLoader.LoadCertificate(derBytes);
    }
    else
    {
        trustedCa = X509CertificateLoader.LoadCertificate(File.ReadAllBytes(localCaPath));
    }
}
#pragma warning restore CA2000

var tls13HandlerFactory = () =>
{
    var handler = new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        SslOptions = new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = SslProtocols.Tls13,
            CertificateRevocationCheckMode = isDevelopment
                ? X509RevocationMode.NoCheck
                : X509RevocationMode.Online
        }
    };

    if (trustedCa is not null)
    {
        handler.SslOptions.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
        {
            if (errors == SslPolicyErrors.None)
            {
                return true;
            }

            using var customChain = new X509Chain();
            customChain.ChainPolicy.RevocationMode = isDevelopment
                ? X509RevocationMode.NoCheck
                : X509RevocationMode.Online;
            customChain.ChainPolicy.DisableCertificateDownloads = true;
            customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            customChain.ChainPolicy.CustomTrustStore.Add(trustedCa);

            return customChain.Build((X509Certificate2)cert!);
        };
    }
    else if (isDevelopment)
    {
        var devThumbprint = builder.Configuration["Security:ExpectedDevCertificateThumbprint"];
        handler.SslOptions.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
        {
            if (errors == SslPolicyErrors.None)
            {
                return true;
            }

            if (cert is X509Certificate2 xc && !string.IsNullOrWhiteSpace(devThumbprint))
            {
                var actualThumbprint = xc.GetCertHashString(HashAlgorithmName.SHA256);
                return string.Equals(actualThumbprint, devThumbprint, StringComparison.OrdinalIgnoreCase);
            }

            return false;
        };
    }

    return handler;
};

var sharedTlsHandler = tls13HandlerFactory();
builder.Services.AddSingleton<HttpMessageHandler>(sharedTlsHandler);

var authority = keycloakSection["Authority"]?.TrimEnd('/');
var audience = keycloakSection["Audience"];

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;
        options.Authority = authority;
        options.Audience = audience;
        options.RequireHttpsMetadata = !string.Equals(keycloakSection["RequireHttpsMetadata"], "false", StringComparison.OrdinalIgnoreCase);

        options.BackchannelHttpHandler = sharedTlsHandler;
        options.Backchannel = new HttpClient(sharedTlsHandler) { Timeout = TimeSpan.FromSeconds(15) };

        if (!string.IsNullOrWhiteSpace(authority) && string.IsNullOrWhiteSpace(testPublicKey))
        {
            var metadataEndpoint = $"{authority}/.well-known/openid-configuration";

            var configManagerHandler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) =>
                {
                    if (errors == SslPolicyErrors.None)
                    {
                        return true;
                    }

                    if (trustedCa is not null)
                    {
                        using var customChain = new X509Chain();
                        customChain.ChainPolicy.RevocationMode = isDevelopment
                            ? X509RevocationMode.NoCheck
                            : X509RevocationMode.Online;
                        customChain.ChainPolicy.DisableCertificateDownloads = true;
                        customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                        customChain.ChainPolicy.CustomTrustStore.Add(trustedCa);
                        return customChain.Build((X509Certificate2)cert!);
                    }

                    return false;
                }
            };

            options.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                metadataEndpoint,
                new OpenIdConnectConfigurationRetriever(),
                new HttpDocumentRetriever(new HttpClient(configManagerHandler) { Timeout = TimeSpan.FromSeconds(15) })
                {
                    RequireHttps = true
                });
        }

        var allowedIssuers = new List<string>();
        if (!string.IsNullOrWhiteSpace(authority))
        {
            allowedIssuers.Add(authority);
            if (authority.Contains("keycloak:8443", StringComparison.OrdinalIgnoreCase))
            {
                allowedIssuers.Add(authority.Replace("keycloak:8443", "localhost:8443", StringComparison.OrdinalIgnoreCase));
            }
        }

        if (isDevelopment && !allowedIssuers.Contains("https://localhost:8443/realms/sentinel"))
        {
            allowedIssuers.Add("https://localhost:8443/realms/sentinel");
        }

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuers = allowedIssuers,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            ClockSkew = isDevelopment ? TimeSpan.FromSeconds(60) : TimeSpan.Zero,
            ValidateIssuerSigningKey = true,
            ValidAlgorithms = ["PS256", "ES256"]
        };

        // Support test public key when testing without Keycloak discovery (Acceptance Tests)
        if (isDevelopment && !string.IsNullOrWhiteSpace(testPublicKey))
        {
            var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(testPublicKey), out _);
            var key = new ECDsaSecurityKey(ecdsa) { KeyId = "test-authority-key" };
            options.TokenValidationParameters.IssuerSigningKey = key;
            options.TokenValidationParameters.IssuerSigningKeys = [key];
            options.ConfigurationManager = null;
        }

        // Library-provided handlers: DPoP-scheme extraction, TokenValidationService (session blacklist +
        // jti single use), sanitized RFC 9457 401 challenge and JWKS kid-miss telemetry.
        options.Events = SentinelJwtBearerEvents.Create();
    });

builder.Services
    .AddRedisSecurityCaches(builder.Configuration.GetSection("Sentinel:Redis"))
    .AddApplicationLayer(builder.Configuration)
    .AddSsfProcessing(builder.Configuration)
    .AddRarValidation(builder.Configuration)
    .AddKeycloakIntegration(builder.Configuration)
    .AddInfrastructureLayer(builder.Configuration);

builder.Services.AddSingleton<IPrivacyKeyManager>(new DefaultPrivacyKeyManager());
builder.Services.AddSingleton<IPrivacyPreservingHasher, PrivacyPreservingHasher>();

_ = builder.Services.AddHttpClient("keycloak-admin").ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(IUmaPermissionService).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(ITokenRefreshService).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(ITokenExchangeService).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(IIdentityRegistry).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(IUserProfileManager).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(IIdentityFederationProvider).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(IAuthRevocationService).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(KeycloakConfigurationManager).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
_ = builder.Services.AddHttpClient(typeof(ICaptchaService).FullName!).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);

builder.Services.AddSingleton(Options.Create(new SdJwtVerificationOptions
{
    RequireKeyBindingNonce = false,
    KeyBindingMaxAgeSeconds = 300,
    AllowedClockSkewSeconds = 60,
    AllowedDisclosureHashAlgorithms = ["sha-256"]
}));
builder.Services.AddSingleton<SdJwtVerificationOptions>(sp => sp.GetRequiredService<IOptions<SdJwtVerificationOptions>>().Value);

builder.Services.AddTransient<SdJwtPresenter>();
builder.Services.AddTransient<ISdJwtTokenValidator>(sp =>
    new SampleSdJwtTokenValidator(
        sp.GetRequiredService<IConfiguration>(),
        sp.GetRequiredService<IOptions<SdJwtVerificationOptions>>(),
        sp.GetRequiredService<IWebHostEnvironment>()
    ));

builder.Services.AddSingleton<ISsfTokenValidator>(sp =>
    new SsfTokenValidator(
        sp.GetRequiredService<IConfiguration>(),
        sp.GetRequiredService<IWebHostEnvironment>(),
        sp.GetService<IConfigurationManager<OpenIdConnectConfiguration>>()
    ));

builder.Services.AddSentinelHostBridges();

builder.Services.AddAuthorizationBuilder()
    .AddPolicy("ScopeProfile", policy =>
        policy.RequireAuthenticatedUser().AddRequirements(new ScopeRequirement("profile")))
    .AddPolicy("ScopeDocumentsRead", policy =>
        policy.RequireAuthenticatedUser().AddRequirements(new ScopeRequirement("documents:read")))
    .AddPolicy("ScopeDocumentsWrite", policy =>
        policy.RequireAuthenticatedUser().AddRequirements(new ScopeRequirement("documents:write")));

// TEST-HARNESS ONLY tuning knobs (Option A): the reference host enforces
// strict demo quotas by default, but SRE load legs override them via
// Sentinel__RateLimiting__* env vars so load signal is not drowned in 429s.
// Quota ENFORCEMENT itself is covered by dedicated tests (S07, bypass suites),
// not by the load gate. Defaults preserve the documented demo behavior.
builder.Services.AddSingleton<Sentinel.Redis.RedisRequestQuota>();
var rateLimitSection = builder.Configuration.GetSection("Sentinel:RateLimiting");
var primaryPermitLimit = rateLimitSection.GetValue<int?>("PrimaryPermitLimit") ?? 20;
var primaryQueueLimit = rateLimitSection.GetValue<int?>("PrimaryQueueLimit") ?? 5;
var primaryWindowSeconds = rateLimitSection.GetValue<int?>("PrimaryWindowSeconds") ?? 10;
var floorPermitLimit = rateLimitSection.GetValue<int?>("FloorPermitLimit") ?? 100;
var floorQueueLimit = rateLimitSection.GetValue<int?>("FloorQueueLimit") ?? 2;
var floorWindowSeconds = rateLimitSection.GetValue<int?>("FloorWindowSeconds") ?? 10;

var networkFloor = PartitionedRateLimiter.Create<HttpContext, string>(context =>
    RateLimitPartition.GetSlidingWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "anonymous-ip",
        _ => new SlidingWindowRateLimiterOptions
        {
            PermitLimit = floorPermitLimit,
            Window = TimeSpan.FromSeconds(floorWindowSeconds),
            SegmentsPerWindow = 2,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
            QueueLimit = floorQueueLimit
        }));

static async ValueTask RejectQuotaAsync(HttpContext context, CancellationToken token)
{
    context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
    context.Response.Headers.Append("Retry-After", "10");

    var problem = new ProblemDetails
    {
        Type = "/errors/rate-limit-exceeded",
        Title = "Too Many Requests",
        Status = StatusCodes.Status429TooManyRequests,
        Detail = "Rate limit quota exceeded. Please wait before retrying.",
        Instance = context.Request.Path
    };

    await context.Response.WriteAsJsonAsync(problem, SampleJsonContext.Default.ProblemDetails,
        cancellationToken: token);
}

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = static (context, token) => RejectQuotaAsync(context.HttpContext, token);
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
        RateLimitPartition.GetSlidingWindowLimiter(
            ResolveRateLimitPartitionKey(context),
            _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = primaryPermitLimit,
                Window = TimeSpan.FromSeconds(primaryWindowSeconds),
                SegmentsPerWindow = 2,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = primaryQueueLimit
            }));
});

static string ResolveRateLimitPartitionKey(HttpContext context)
{
    if (context.User.Identity is System.Security.Claims.ClaimsIdentity { IsAuthenticated: true } identity &&
        identity.FindFirst("sub") is { } subject && !string.IsNullOrWhiteSpace(subject.Value))
    {
        return $"sub:{subject.Issuer.Length}:{subject.Issuer}:{subject.Value}";
    }

    var remoteIp = context.Connection.RemoteIpAddress?.ToString();
    return !string.IsNullOrWhiteSpace(remoteIp) ? $"ip:{remoteIp}" : "ip:anonymous";
}

builder.Services.AddSentinelAspNetCore().AddAll().ConfigureAcrRanking();
builder.Services.AddSingleton<DocumentRepository>();

var app = builder.Build();
if (!string.IsNullOrWhiteSpace(app.Configuration["Keycloak:DpopPrivateKeyPath"]))
    _ = app.Services.GetRequiredService<Sentinel.Keycloak.Dpop.KeycloakDpopProofFactory>();

if (trustedCa is not null)
{
    app.Lifetime.ApplicationStopping.Register(trustedCa.Dispose);
}

app.UseExceptionHandler(errorApp =>
{
    errorApp.Run(async context =>
    {
        if (context.Response.HasStarted)
        {
            return;
        }

        var statusCode = context.Response.StatusCode != StatusCodes.Status200OK
            ? context.Response.StatusCode
            : StatusCodes.Status500InternalServerError;

        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/problem+json; charset=utf-8";

        var problem = new ProblemDetails
        {
            Type = "/errors/internal",
            Title = statusCode == StatusCodes.Status500InternalServerError ? "Unexpected error" : "Request failed",
            Detail = "An unexpected error occurred while processing the request.",
            Status = statusCode,
            Extensions = { ["traceId"] = context.TraceIdentifier }
        };

        var json = JsonSerializer.Serialize(problem, SampleJsonContext.Default.ProblemDetails);
        await context.Response.WriteAsync(json);
    });
});

app.UseForwardedHeaders();
app.UseHttpsRedirection();
if (allowedCorsOrigins.Length > 0)
{
    app.UseCors();
}

app.MapGet("/health/live", () => Results.Ok()).ShortCircuit();
app.MapGet("/health/ready", async (Sentinel.Redis.RedisRequestQuota redis, HttpContext context) =>
{
    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
    timeout.CancelAfter(TimeSpan.FromSeconds(2));
    try
    {
        var tls = context.RequestServices.GetService<Sentinel.AspNetCore.Infrastructure.KestrelCertificateReloader>();
        if ((tls == null || tls.CurrentCertificate?.NotAfter.ToUniversalTime() > DateTime.UtcNow) &&
            await redis.IsReadyAsync(timeout.Token))
            return Results.Ok();
    }
    catch (Exception ex) when (ex is StackExchange.Redis.RedisException or TimeoutException or OperationCanceledException)
    {
        // Keep the process live while its primary is unavailable.
    }
    return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
}).ShortCircuit();

app.Lifetime.ApplicationStopped.Register(networkFloor.Dispose);
app.Use(async (context, next) =>
{
    using var lease = await networkFloor.AcquireAsync(context, cancellationToken: context.RequestAborted);
    if (!lease.IsAcquired)
    {
        await RejectQuotaAsync(context, context.RequestAborted);
        return;
    }

    await next(context);
});
app.UseSentinelPreAuthenticationSecurity();
app.UseAuthentication();
app.UseRateLimiter();
if (rateLimitSection.GetValue<bool>("Distributed"))
{
    var quota = app.Services.GetRequiredService<Sentinel.Redis.RedisRequestQuota>();
    app.Use(async (context, next) =>
    {
        try
        {
            if (!await quota.TryAcquireAsync(ResolveRateLimitPartitionKey(context), primaryPermitLimit,
                    primaryWindowSeconds, context.RequestAborted))
            {
                await RejectQuotaAsync(context, context.RequestAborted);
                return;
            }
        }
        catch (Exception ex) when (ex is StackExchange.Redis.RedisException or TimeoutException)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        await next(context);
    });
}
app.UseSentinelPostAuthenticationSecurity();
app.UseAuthorization();
app.MapOpenApi();
app.MapPrometheusScrapingEndpoint();
app.MapScalarApiReference("/docs", options =>
{
    options.Title = "Sentinel API Documentation";
    options.Theme = ScalarTheme.Moon;
    options.DefaultHttpClient = new KeyValuePair<ScalarTarget, ScalarClient>(ScalarTarget.CSharp, ScalarClient.HttpClient);
});

const string securityPrefix = "v1";
const string documentsPrefix = "v1/documents";
const string financePrefix = "api/v1/finance";
const string showcasePrefix = "v1";

app.MapGet("/", () => TypedResults.Ok(new SampleInfoResponse(
        "Sentinel.Sample.MinimalApi",
        "/docs",
        new EndpointMap("/healthz", $"/{securityPrefix}", $"/{documentsPrefix}", $"/{financePrefix}", $"/{showcasePrefix}"))))
    .AllowAnonymous();

app.MapGet("/healthz", () => TypedResults.Ok(new HealthResponse("ok", DateTimeOffset.UtcNow))).AllowAnonymous();

app.MapSentinelSecurity();
app.MapDocumentEndpoints(documentsPrefix);
app.MapFinanceEndpoints(financePrefix);
app.MapShowcaseEndpoints(showcasePrefix);

app.Run();

internal sealed class DefaultPrivacyKeyManager : IPrivacyKeyManager
{
    private static readonly byte[] MasterPepper =
    [
        0x5E, 0x2A, 0xC1, 0x9B, 0x77, 0x44, 0xD8, 0x13,
        0xA6, 0x0F, 0x3B, 0xE9, 0x81, 0x50, 0xCC, 0x27,
        0x92, 0x4D, 0x1E, 0xB0, 0x63, 0xFA, 0x09, 0x35,
        0xC8, 0x72, 0xE5, 0x14, 0x8D, 0x4A, 0x6F, 0xD1
    ];

    public ReadOnlySpan<byte> GetMasterPepper() => MasterPepper;
}

internal sealed record SampleInfoResponse(string Service, string Docs, EndpointMap Endpoints);
internal sealed record EndpointMap(string Health, string Security, string Documents, string Finance, string Showcase);
internal sealed record HealthResponse(string Status, DateTimeOffset Utc);
