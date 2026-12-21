using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Abstractions.SSF;
using ISsfEventProcessor = Sentinel.Application.Auth.Interfaces.ISsfEventProcessor;

namespace Sentinel.AspNetCore.Endpoints;

/// <summary>
///     Shared Signals and Events (SSF) Endpoints - RFC 8936 implementation for event-driven security signaling.
///     Receives signed SET (Security Event Token) from upstream IdP (OpenBanking, enterprise)
///     and processes session invalidation, token revocation, credential compromise signals.
/// </summary>
internal static class SsfEndpoints
{
    public static void MapSsfEndpoints(this RouteGroupBuilder group)
    {
        var ssfGroup = group.MapGroup("/ssf").WithTags("Security Event Token");

        ssfGroup.MapPost("/events", ReceiveEventAsync)
            .AllowAnonymous()
            .Produces(StatusCodes.Status202Accepted)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable)
            .Produces<DeliveryError>(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status404NotFound);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Route Handler
    // ─────────────────────────────────────────────────────────────────────────────

    private static async Task<IResult> ReceiveEventAsync(
        HttpRequest request,
        [FromServices] IOptionsMonitor<SsfOptions> optionsMonitor,
        [FromServices] ILoggerFactory loggerFactory,
        CancellationToken ct)
    {
        var logger = loggerFactory.CreateLogger("Sentinel.AspNetCore.Endpoints.SsfEndpoints");
        var ssfOptions = optionsMonitor.CurrentValue;

        // SSF feature flag - return 404 if disabled (RFC 8936: clients should assume SSF not supported)
        if (!ssfOptions.Enabled)
        {
            return TypedResults.NotFound();
        }

        // Validate authentication token if configured (prevents replay attacks on public endpoint)
        if (ssfOptions.RequireAuthToken && !IsAuthTokenValid(request, ssfOptions))
        {
            logger.LogWarning("security:ssf_auth_failed SSF Webhook token verification failed.");
            return TypedResults.NotFound(); // Route obfuscation: obfuscating endpoint existence
        }

        var setToken = await ReadSecurityEventTokenAsync(request, ct);
        if (string.IsNullOrWhiteSpace(setToken))
        {
            return RejectDelivery(request.HttpContext, SsfErrorCodes.InvalidRequest,
                "SET token is required. Provide as raw JWT with Content-Type application/secevent+jwt or as 'set' property in JSON.");
        }

        // Resolved only after the feature flag and webhook auth checks: a disabled or unauthenticated
        // receiver must answer 404 even when the SSF processing graph is not registered.
        var processor = request.HttpContext.RequestServices.GetRequiredService<ISsfEventProcessor>();
        var result = await processor.ProcessAsync(setToken, ct);
        if (result.IsRetryable)
        {
            request.HttpContext.Response.Headers.RetryAfter = "5";
            return TypedResults.Problem(
                type: "/errors/service-unavailable",
                detail: "The event was not applied. Deliver it again.",
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }

        if (result.IsSuccess)
        {
            return TypedResults.StatusCode(StatusCodes.Status202Accepted);
        }

        logger.LogWarning("SSF event rejected. Unauthorized={Unauthorized}, Error={Error}",
            result.IsUnauthorized, result.Error);

        return result.IsUnauthorized
            ? TypedResults.Problem(
                type: "/errors/ssf-unauthorized",
                detail: result.Error ?? "Invalid SET signature or issuer.",
                statusCode: StatusCodes.Status401Unauthorized)
            : RejectDelivery(request.HttpContext, result.ErrorCode ?? SsfErrorCodes.InvalidRequest,
                result.Error ?? "SET processing failed.");
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────────

    /// <summary>The body of a rejected delivery (RFC 8935 section 2.3).</summary>
    internal sealed record DeliveryError(string Err, string Description);

    // RFC 8935 section 2.3 defines this shape. Transmitters read "err", so it is not a problem document.
    private static JsonHttpResult<DeliveryError> RejectDelivery(HttpContext context, string errorCode,
        string description)
    {
        context.Response.Headers.ContentLanguage = "en";
        return TypedResults.Json(new DeliveryError(errorCode, description),
            AspNetCoreJsonContext.Default.DeliveryError,
            contentType: "application/json",
            statusCode: StatusCodes.Status400BadRequest);
    }

    /// <summary>
    ///     Validates the credential in <c>Authorization: Bearer</c>, which an SSF transmitter sends when the stream
    ///     sets <c>authorization_header</c>, or in the SSF-Auth-Token header, using secure, zero-allocation SHA-256 length normalization
    ///     and constant-time comparison to mathematically eliminate timing side-channel attacks.
    /// </summary>
    private static bool IsAuthTokenValid(HttpRequest request, SsfOptions ssfOptions)
    {
        var configuredToken = ssfOptions.AuthToken;
        if (string.IsNullOrWhiteSpace(configuredToken))
        {
            return false;
        }

        var suppliedToken = request.Headers["SSF-Auth-Token"].ToString();
        if (suppliedToken.Length == 0
            && request.Headers.Authorization is [{ } authorization]
            && authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            suppliedToken = authorization["Bearer ".Length..].Trim();
        }

        if (string.IsNullOrWhiteSpace(suppliedToken))
        {
            return false;
        }

        var maxConfiguredBytes = Encoding.UTF8.GetMaxByteCount(configuredToken.Length);
        var maxSuppliedBytes = Encoding.UTF8.GetMaxByteCount(suppliedToken.Length);

        var configuredBytes = maxConfiguredBytes <= 512
            ? stackalloc byte[maxConfiguredBytes]
            : new byte[maxConfiguredBytes];
        var suppliedBytes = maxSuppliedBytes <= 512 ? stackalloc byte[maxSuppliedBytes] : new byte[maxSuppliedBytes];

        var configuredLen = Encoding.UTF8.GetBytes(configuredToken, configuredBytes);
        var suppliedLen = Encoding.UTF8.GetBytes(suppliedToken, suppliedBytes);

        Span<byte> configuredHash = stackalloc byte[32];
        Span<byte> suppliedHash = stackalloc byte[32];

        SHA256.HashData(configuredBytes[..configuredLen], configuredHash);
        SHA256.HashData(suppliedBytes[..suppliedLen], suppliedHash);

        return CryptographicOperations.FixedTimeEquals(configuredHash, suppliedHash);
    }

    /// <summary>
    ///     Reads SET token from either:
    ///     1. Raw JWT body with Content-Type application/secevent+jwt (RFC 8936)
    ///     2. JSON payload with 'set' property
    /// </summary>
    private static async Task<string?> ReadSecurityEventTokenAsync(HttpRequest request, CancellationToken ct)
    {
        // Bound the unauthenticated body before buffering it (DoS prevention). A SET is a compact JWS;
        // anything larger than the cap is rejected as "no token" (400) rather than read into memory.
        if (request.ContentLength > MaxSetBodyBytes)
        {
            return null;
        }

        var body = await ReadBoundedBodyAsync(request.Body, ct);
        if (body is null)
        {
            return null;
        }

        if (request.ContentType?.Contains("application/secevent+jwt", StringComparison.OrdinalIgnoreCase) == true)
        {
            return Encoding.UTF8.GetString(body).Trim();
        }

        try
        {
            using var payload = JsonDocument.Parse(body);

            // Exception shielding: TryGetProperty throws on a non-object root and GetString throws on a
            // non-string value. Both are client errors and must surface as 400, never as a host 5xx.
            if (payload.RootElement.ValueKind == JsonValueKind.Object
                && payload.RootElement.TryGetProperty("set", out var setProp)
                && setProp.ValueKind == JsonValueKind.String)
            {
                return setProp.GetString();
            }

            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private const int MaxSetBodyBytes = 64 * 1024;

    private static async Task<byte[]?> ReadBoundedBodyAsync(Stream body, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > MaxSetBodyBytes)
            {
                return null;
            }

            await buffer.WriteAsync(chunk.AsMemory(0, read), ct);
        }

        return buffer.ToArray();
    }
}
