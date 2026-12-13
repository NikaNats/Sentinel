using Sentinel.Security.Abstractions.DPoP;
﻿using System.Text.Json;
using AdversarialTestHost;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.AspNetCore.Extensions;
using Sentinel.Infrastructure.DependencyInjection;
using Sentinel.Redis.Extensions;
using Sentinel.SdJwt;
using Sentinel.Security.Abstractions.SSF;
using Sentinel.Security.Diagnostics;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    // Anchor the content root to the app directory so appsettings.json (shipped
    // next to the binary) is loaded regardless of the launch working directory -
    // the AOT gate boots the published binary from the repo root.
    ContentRootPath = AppContext.BaseDirectory,
    Args = args
});

builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxConcurrentConnections = 15000;
    options.Limits.MaxConcurrentUpgradedConnections = 15000;
    options.Limits.MaxRequestBodySize = 10 * 1024;
    options.Limits.MinRequestBodyDataRate = new MinDataRate(100, TimeSpan.FromSeconds(10));
    options.Limits.MinResponseDataRate = new MinDataRate(100, TimeSpan.FromSeconds(10));
    options.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(2);
});

builder.Services.AddProblemDetails();

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.TypeInfoResolverChain.Add(TestHostJsonContext.Default);
});

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;
        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                var authHeader = context.Request.Headers.Authorization.ToString();
                if (authHeader.StartsWith("DPoP ", StringComparison.OrdinalIgnoreCase))
                {
                    context.Token = authHeader["DPoP ".Length..].Trim();
                }

                return Task.CompletedTask;
            },
            OnChallenge = async context =>
            {
                context.HandleResponse();
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                context.Response.ContentType = "application/problem+json; charset=utf-8";

                var problem = new ProblemDetails
                {
                    Type = "/errors/unauthorized",
                    Title = "Authentication required",
                    Status = StatusCodes.Status401Unauthorized,
                    Detail = context.ErrorDescription ?? "Missing or invalid token"
                };

                var json = JsonSerializer.Serialize(problem, TestHostJsonContext.Default.ProblemDetails);
                await context.Response.WriteAsync(json);
            }
        };

        options.Authority = "https://localhost:8443/realms/sentinel";
        options.Audience = "sentinel-api";
        options.RequireHttpsMetadata = false;

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            SignatureValidator = (token, _) => new JsonWebToken(token)
        };
    });

builder.Services.AddAuthorizationBuilder();
builder.Services.AddSingleton<IPrivacyKeyManager, LoadTestPrivacyKeyManager>();
builder.Services.AddSingleton<IPrivacyPreservingHasher, PrivacyPreservingHasher>();

builder.Services
    .AddRedisSecurityCaches(builder.Configuration.GetSection("Sentinel:Redis"))
    .AddSentinelCore(builder.Configuration)
    .AddDPoP(builder.Configuration)
    .AddTelemetry();

builder.Services.AddTransient<ISdJwtTokenValidator, SampleSdJwtTokenValidator>();
builder.Services.AddSingleton<ISsfTokenValidator, SampleSsfTokenValidator>();
builder.Services.AddScoped<IAuthRevocationService, SampleAuthRevocationService>();

builder.Services.AddSentinelAspNetCore()
    .AddAll()
    .ConfigureAcrRanking();

builder.Services.AddOpenApi();

var app = builder.Build();

if (app.Configuration["SENTINEL_AOT_PROBE"] == "1")
{
    using var scope = app.Services.CreateScope();
    using var signer = new Sentinel.Keycloak.Dpop.KeycloakDpopProofFactory();
    const string target = "https://localhost/resource";
    using var header = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(signer.CreateProof("GET", target).Split('.')[0]));
    var thumbprint = scope.ServiceProvider.GetRequiredService<IDpopThumbprintComputer>()
        .Compute(header.RootElement.GetProperty("jwk"));
    // Synthetic access token only exercises binding. Authentication is tested separately.
    var token = "eyJhbGciOiJQUzI1NiJ9." + Base64UrlEncoder.Encode("{\"cnf\":{\"jkt\":\"" + thumbprint + "\"}}") + ".AA";
    var proof = new DpopValidationRequest(signer.CreateProof("GET", target, token), "GET", new Uri(target), token);
    var validator = scope.ServiceProvider.GetRequiredService<IDpopProofValidator>();
    var first = await validator.ValidateAsync(proof);
    if (!first.IsSuccess || (await validator.ValidateAsync(proof)).ErrorMessage != "jti_replay_detected")
        throw new InvalidOperationException("DPoP binding or Redis replay check failed. " + first.ErrorMessage);
    Console.WriteLine("DPoP binding and Redis replay check passed.");
    if (args.Contains("--probe-only")) return;
}

app.Use(async (context, next) =>
{
    await next();
    if (context.Response.StatusCode == 400 && !context.Response.HasStarted &&
        string.IsNullOrEmpty(context.Response.ContentType))
    {
        context.Response.ContentType = "application/problem+json; charset=utf-8";
        var problem = new ProblemDetails
        {
            Type = "/errors/bad-request",
            Title = "Bad Request",
            Status = 400,
            Detail = "The request is malformed or contains invalid headers."
        };
        var json = JsonSerializer.Serialize(problem, TestHostJsonContext.Default.ProblemDetails);
        await context.Response.WriteAsync(json);
    }
});

app.UseStatusCodePages();
app.UseAuthentication();
app.UseSentinelSecurityPipeline();
app.UseAuthorization();

app.MapOpenApi();

app.MapGet("/",
    () => TypedResults.Ok(new SampleInfoResponse("Sentinel", "/openapi",
        new EndpointMap("/healthz", "/api/system/security", "/api/v1/documents", "/api/v1/finance",
            "/api/v1/showcase")))).AllowAnonymous();
app.MapGet("/healthz", () => TypedResults.Ok(new HealthResponse("ok", DateTimeOffset.UtcNow))).AllowAnonymous();
app.MapPost("/api/system/security/auth/refresh",
        (RefreshRequest request) => TypedResults.Ok(new RefreshResponse("mock-access-token", "mock-refresh-token")))
    .AllowAnonymous();
app.MapPost("/api/system/security/auth/change-password", (ChangePasswordRequest request) => TypedResults.NoContent())
    .RequireAuthorization();
app.MapPost("/api/system/security/auth/logout", (RevokeRequest request) => TypedResults.NoContent())
    .RequireAuthorization();
app.MapGet("/api/system/security/auth/sessions", () => TypedResults.Ok(Array.Empty<object>())).RequireAuthorization();
app.MapDelete("/api/system/security/auth/sessions/{sessionId}", (string sessionId) => TypedResults.NoContent())
    .RequireAuthorization();
app.MapPost("/api/system/security/auth/logout-all", () => TypedResults.NoContent()).RequireAuthorization();
app.MapDelete("/api/system/security/auth/account", () => TypedResults.NoContent()).RequireAuthorization();
app.MapPost("/api/system/security/auth/token-exchange",
    (TokenExchangeRequest request) => TypedResults.Ok(new TokenExchangeResponse("mock-access-token",
        "mock-refresh-token", "Bearer", 3600, "openid profile"))).AllowAnonymous();
app.MapPost("/api/system/security/auth/backchannel-logout", () => TypedResults.Ok()).AllowAnonymous();
app.MapPost("/api/system/security/ssf/events", () => TypedResults.Accepted("/api/system/security/ssf/events"))
    .RequireAuthorization();
app.MapGet("/api/v1/documents", () => TypedResults.Ok(Array.Empty<DocumentSummaryDto>())).RequireAuthorization();
app.MapPost("/api/v1/documents", (CreateDocumentRequest request) =>
{
    var id = Guid.NewGuid().ToString();
    return TypedResults.Created($"/api/v1/documents/{id}",
        new DocumentSummaryDto(id, request.Title, request.Content.Length, DateTimeOffset.UtcNow));
}).RequireAuthorization();
app.MapGet("/api/v1/documents/{id}",
        (string id) => id == "99999999-9999-9999-9999-999999999999"
            ? Results.NotFound()
            : Results.Ok(new DocumentDetailDto(id, "Test Document", "Preview content...", 100, DateTimeOffset.UtcNow)))
    .RequireAuthorization();
app.MapDelete("/api/v1/documents/{id}",
    (string id) => id switch
    {
        "forbidden-id" => Results.Forbid(),
        "notfound-id" => Results.NotFound(),
        _ => Results.NoContent()
    }).RequireAuthorization();
app.MapPost("/api/v1/finance/transfer", (TransferRequest request, HttpContext context) =>
{
    var sub = context.User.FindFirst("sub")?.Value ?? "anonymous";
    return TypedResults.Ok(new TransferResponse("Approved", request.TransactionId,
        $"Transfer of {request.Amount} {request.Currency.ToUpperInvariant()} approved for subject {sub}.",
        DateTimeOffset.UtcNow));
}).RequireAuthorization();
app.MapGet("/api/v1/showcase/security-context", (HttpContext context) =>
{
    var sub = context.User.FindFirst("sub")?.Value ?? "anonymous";
    return TypedResults.Ok(
        new SecurityContextDto(sub, "urn:sentinel:test", "mock-jkt", 0, Guid.NewGuid().ToString("N")));
}).RequireAuthorization();

app.MapGet("/api/v1/showcase/profile", () =>
{
    var profile = new Dictionary<string, string> { ["sub"] = "test-user" };
    return TypedResults.Ok(profile);
}).AllowAnonymous();

app.MapGet("/api/v1/showcase/test/protected", () =>
{
    var response = new ShowcaseTestResponse("test-user", "acr2");
    return TypedResults.Ok(response);
}).RequireAuthorization();

app.MapGet("/api/v1/showcase/test/step-up", () =>
{
    var response = new ShowcaseTestResponse("test-user", "acr3");
    return TypedResults.Ok(response);
}).RequireAuthorization();

await app.RunAsync();

internal sealed class LoadTestPrivacyKeyManager : IPrivacyKeyManager
{
    private readonly byte[] _pepper = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

    public ReadOnlySpan<byte> GetMasterPepper() => _pepper;
}
