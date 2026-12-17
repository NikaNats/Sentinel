using System.Diagnostics;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.EntityFrameworkCore;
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
using Sentinel.AspNetCore.Endpoints;
using Sentinel.AspNetCore.Extensions;
using Sentinel.AspNetCore.Infrastructure;
using Sentinel.Infrastructure.Auth;
using Sentinel.Infrastructure.DependencyInjection;
using Sentinel.Keycloak.Extensions;
using Sentinel.Security.Diagnostics;
using Sentinel.RAR.Extensions;
using Sentinel.EntityFrameworkCore;
using Sentinel.EntityFrameworkCore.Extensions;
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

var isDevelopment = builder.Environment.IsDevelopment();
builder.Services.AddSingleton<IPrivacyKeyManager>(SampleSecrets.Create(builder));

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

if (isDevelopment) builder.Services.AddOpenApi();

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
            .WithHeaders("Authorization", "DPoP", "Content-Type", "Idempotency-Key", "SSF-Auth-Token", "X-SD-JWT-Nonce")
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
    if (trustedProxies.Length == 0)
        throw new InvalidOperationException("Configure trusted proxy networks before enabling forwarded headers.");
    foreach (var cidr in trustedProxies)
    {
        if (!IPNetwork.TryParse(cidr, out var network) || network.PrefixLength == 0)
            throw new InvalidOperationException("Specify a restricted trusted proxy CIDR.");
        options.KnownIPNetworks.Add(network);
    }
});

builder.Services.Configure<JsonOptions>(options =>
{
    options.SerializerOptions.Encoder = JavaScriptEncoder.Default;
    options.SerializerOptions.TypeInfoResolverChain.Insert(0, SampleJsonContext.Default);
});

builder.Services
    .AddRedisSecurityCaches(builder.Configuration.GetSection("Sentinel:Redis"))
    .AddApplicationLayer(builder.Configuration)
    .AddSsfProcessing(builder.Configuration)
    .AddRarValidation(builder.Configuration)
    .AddKeycloakIntegration(builder.Configuration)
    .AddInfrastructureLayer(builder.Configuration);

if (builder.Configuration.GetValue<bool>("Sentinel:UseHybridSessionBlacklist"))
{
    var connection = builder.Configuration.GetConnectionString("Postgres")
        ?? throw new InvalidOperationException("Hybrid session validation requires ConnectionStrings:Postgres.");
    builder.Services.TryAddSingleton(TimeProvider.System);
    builder.Services.AddDbContextFactory<SentinelSecurityDbContext>(options => options.UseNpgsql(connection));
    builder.Services.AddHybridSessionBlacklistCache(options =>
    {
        options.PubSubChannelPrefix = builder.Configuration["Sentinel:Redis:KeyPrefix"] ?? "sentinel:";
        options.DatabaseReadTimeout = builder.Configuration.GetValue<TimeSpan?>("Sentinel:SessionDatabaseReadTimeout");
    });
}

var trustedCa = builder.AddSampleAuthentication();
builder.Services.AddSingleton<IPrivacyPreservingHasher, PrivacyPreservingHasher>();

builder.Services.AddSingleton(Options.Create(new SdJwtVerificationOptions
{
    RequireKeyBindingNonce = true,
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
        sp.GetRequiredService<IWebHostEnvironment>(),
        sp.GetRequiredService<IConfigurationManager<OpenIdConnectConfiguration>>()
    ));

builder.Services.AddSingleton<ISsfTokenValidator>(sp =>
    new SsfTokenValidator(
        sp.GetRequiredService<IConfiguration>(),
        sp.GetRequiredService<IWebHostEnvironment>(),
        sp.GetRequiredService<IConfigurationManager<OpenIdConnectConfiguration>>()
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
if (app.Configuration.GetValue<bool>("Sentinel:UseHybridSessionBlacklist"))
{
    // Verify the schema and initialize the EF model before accepting traffic.
    var factory = app.Services.GetRequiredService<IDbContextFactory<SentinelSecurityDbContext>>();
    await using var context = await factory.CreateDbContextAsync();
    _ = await context.SessionBlacklist.AsNoTracking().AnyAsync();
}
if (!string.IsNullOrWhiteSpace(app.Configuration["Keycloak:DpopPrivateKeyPath"]))
    _ = app.Services.GetRequiredService<Sentinel.Keycloak.Dpop.KeycloakDpopProofFactory>();

if (trustedCa is not null)
{
    app.Lifetime.ApplicationStopped.Register(trustedCa.Dispose);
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
var transferCircuit = new TransferDependencyCircuit(app.Services.GetRequiredService<TimeProvider>());
app.Use(transferCircuit.InvokeAsync);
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
if (isDevelopment)
{
    app.MapOpenApi();
    if (app.Configuration.GetValue<bool>("Fapi:EnableLocalResource"))
    {
        app.MapGet("/fapi/resource", async (HttpContext context, IHttpClientFactory factory) =>
        {
            if (context.Items["dpop.jkt"] is not string { Length: > 0 } ||
                !context.Request.Headers.Authorization.ToString().StartsWith("DPoP ", StringComparison.OrdinalIgnoreCase))
                return Results.Unauthorized();

            // JWT validation alone cannot observe a session revoked after code reuse.
            using var client = factory.CreateClient("fapi-introspection");
            using var body = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["token"] = context.Request.Headers.Authorization.ToString()[5..].Trim()
            });
            using var response = await client.PostAsync(client.BaseAddress, body, context.RequestAborted);
            if (!response.IsSuccessStatusCode)
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

            using var payload = System.Text.Json.JsonDocument.Parse(
                await response.Content.ReadAsByteArrayAsync(context.RequestAborted));
            if (!payload.RootElement.TryGetProperty("active", out var active) ||
                active.ValueKind != System.Text.Json.JsonValueKind.True)
                return Results.Unauthorized();

            const string header = "x-fapi-interaction-id";
            var supplied = context.Request.Headers[header].ToString();
            context.Response.Headers[header] = Guid.TryParseExact(supplied, "D", out _) ? supplied : Guid.NewGuid().ToString("D");
            context.Response.Headers.CacheControl = "no-store";
            return Results.Text("""{"account":"synthetic-account"}""", "application/json");
        }).RequireAuthorization();
    }
    app.MapPrometheusScrapingEndpoint();
    app.MapScalarApiReference("/docs", options =>
    {
        options.Title = "Sentinel API Documentation";
        options.Theme = ScalarTheme.Moon;
        options.DefaultHttpClient = new KeyValuePair<ScalarTarget, ScalarClient>(ScalarTarget.CSharp, ScalarClient.HttpClient);
    });
}

const string securityPrefix = "v1";
const string documentsPrefix = "v1/documents";
const string financePrefix = "api/v1/finance";
const string showcasePrefix = "v1";

app.MapGet("/", () => TypedResults.Ok(new SampleInfoResponse(
        "Sentinel.Sample.MinimalApi",
        isDevelopment ? "/docs" : null,
        new EndpointMap("/healthz", $"/{securityPrefix}", $"/{documentsPrefix}", $"/{financePrefix}", $"/{showcasePrefix}"))))
    .AllowAnonymous();

app.MapGet("/healthz", () => TypedResults.Ok(new HealthResponse("ok", DateTimeOffset.UtcNow))).AllowAnonymous();

app.MapSentinelSecurity();
app.MapDocumentEndpoints(documentsPrefix);
app.MapFinanceEndpoints(financePrefix);
app.MapShowcaseEndpoints(showcasePrefix);

await app.RunAsync();

internal sealed record SampleInfoResponse(string Service, string? Docs, EndpointMap Endpoints);
internal sealed record EndpointMap(string Health, string Security, string Documents, string Finance, string Showcase);
internal sealed record HealthResponse(string Status, DateTimeOffset Utc);
