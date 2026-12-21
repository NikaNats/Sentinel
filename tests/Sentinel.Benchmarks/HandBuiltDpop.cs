using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Dpop;
using StackExchange.Redis;

namespace Sentinel.Benchmarks;

/// <summary>
///     What an application writes itself when it builds DPoP on Microsoft.IdentityModel.Dpop: accept the DPoP scheme,
///     check the proof against the token, share replay state in Redis and answer with a DPoP challenge.
///     It has no server nonces, no session or subject revocation, no 503 mapping when Redis is down and no failure
///     padding. docs/why-sentinel.md quotes its size.
/// </summary>
public static class HandBuiltDpop
{
    private static readonly DpopProofValidator Validator = new();

    public static IServiceCollection AddHandBuiltDpop(this IServiceCollection services, string authority, string audience)
    {
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
        {
            options.Authority = authority;
            options.Audience = audience;
            options.MapInboundClaims = false;
            options.TokenValidationParameters.ValidAlgorithms = ["ES256", "PS256"];
            options.Events = new JwtBearerEvents
            {
                OnMessageReceived = ReadDpopToken,
                OnTokenValidated = ValidateProofAsync,
                OnChallenge = ChallengeAsync
            };
        });
        services.AddAuthorization();
        return services;
    }

    private static Task ReadDpopToken(MessageReceivedContext context)
    {
        var header = context.Request.Headers.Authorization.ToString();
        if (header.StartsWith("DPoP ", StringComparison.OrdinalIgnoreCase))
        {
            context.Token = header["DPoP ".Length..].Trim();
        }
        else
        {
            context.NoResult();
        }

        return Task.CompletedTask;
    }

    private static async Task ValidateProofAsync(TokenValidatedContext context)
    {
        var request = context.Request;
        var proofs = request.Headers["DPoP"];
        var confirmation = context.Principal?.FindFirst("cnf")?.Value;
        if (proofs.Count != 1 || confirmation is null)
        {
            context.Fail("A single proof and a bound token are required.");
            return;
        }

        using var cnf = JsonDocument.Parse(confirmation);
        var result = await Validator.ValidateAsync(
            proofs[0]!,
            request.Method,
            new Uri(UriHelper.BuildAbsolute(request.Scheme, request.Host, request.PathBase, request.Path)),
            request.Headers.Authorization.ToString()["DPoP ".Length..].Trim(),
            cnf.RootElement.TryGetProperty("jkt", out var jkt) ? jkt.GetString() : null,
            new DpopValidationOptions
            {
                JtiReplayCache = context.HttpContext.RequestServices.GetRequiredService<IJtiReplayCache>(),
                AllowedSigningAlgorithms = new HashSet<string> { "ES256", "PS256" }
            },
            context.HttpContext.RequestAborted);
        if (!result.IsValid)
        {
            context.Fail(result.Error?.Message ?? "The proof is not valid.");
        }
    }

    private static Task ChallengeAsync(JwtBearerChallengeContext context)
    {
        context.HandleResponse();
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.Headers.WWWAuthenticate = "DPoP error=\"invalid_token\", algs=\"ES256 PS256\"";
        return Task.CompletedTask;
    }
}

/// <summary>Shares replay state between instances of the application.</summary>
public sealed class RedisJtiReplayCache(IConnectionMultiplexer redis) : IJtiReplayCache
{
    public async Task<bool> TryAddAsync(string jti, DateTimeOffset expiration, CancellationToken cancellationToken) =>
        await redis.GetDatabase().StringSetAsync($"dpop:{jti}", 1, expiration - DateTimeOffset.UtcNow, When.NotExists);
}
