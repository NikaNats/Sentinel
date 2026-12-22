using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using Sentinel.Application.Auth;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.Application.Common.Abstractions;
using Sentinel.AspNetCore.Errors;
using Sentinel.Keycloak;
using Sentinel.Security.Diagnostics;

namespace Sentinel.AspNetCore.Endpoints;

/// <summary>
///     Auth Endpoints - Minimal API equivalents of the legacy AuthController.
///     All endpoints are AOT-compatible with zero reflection and support zero-downtime configuration reload.
/// </summary>
internal static class AuthEndpoints
{
    public static void MapAuthEndpoints(this RouteGroupBuilder group)
    {
        var authGroup = group.MapGroup("/auth").WithTags("Authentication");

        // Token Refresh (AllowAnonymous, DPoP-bound for replay protection)
        authGroup.MapPost("/refresh", RefreshTokenAsync)
            .AllowAnonymous()
            .WithName("RefreshToken")
            .Produces(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized);

        // Logout Current Session (Strict Admin API Revocation - No Refresh Token exposure needed)
        authGroup.MapPost("/logout", LogoutAsync)
            .RequireAuthorization()
            .RequireIdempotency()
            .WithName("Logout")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable);

        // Get Active Sessions
        authGroup.MapGet("/sessions", GetActiveSessionsAsync)
            .RequireAuthorization()
            .WithName("GetActiveSessions")
            .Produces(StatusCodes.Status200OK)
            .ProducesProblem(StatusCodes.Status401Unauthorized);

        // Revoke Session by ID
        authGroup.MapDelete("/sessions/{sessionId}", RevokeSessionAsync)
            .RequireAuthorization()
            .RequireIdempotency()
            .WithName("RevokeSession")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable);

        // Global Logout - All Sessions + Device Tokens
        authGroup.MapPost("/logout-all", GlobalLogoutAsync)
            .RequireAuthorization()
            .RequireIdempotency()
            .WithName("GlobalLogout")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status401Unauthorized)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Route Handlers - AOT-Compatible Endpoint Logic
    // ─────────────────────────────────────────────────────────────────────────────

    private static async Task<IResult> RefreshTokenAsync(
        [FromBody] RefreshRequest request,
        [FromHeader(Name = "DPoP")] string? dpopProof,
        [FromServices] ITokenRefreshService refreshService,
        HttpContext context,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.RefreshToken))
        {
            return TypedResults.Problem(
                "Refresh token is required.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var dpop = dpopProof ?? string.Empty;
        var ipHash = SecurityContextHasher.HashIp(context);
        var result = await refreshService.RefreshTokenAsync(request.RefreshToken, dpop, ipHash, ct);

        // A 2xx from the IdP without an access token is not a successful refresh; never emit 200 with "".
        if (result.IsSuccess && !string.IsNullOrWhiteSpace(result.AccessToken))
        {
            return TypedResults.Ok(new TokenResponseDto(
                result.AccessToken,
                result.RefreshToken));
        }

        if (result.IsReuseDetected)
        {
            return TypedResults.Problem(
                type: ErrorCodes.TokenTheftDetected,
                title: "Session Terminated",
                detail: "Security policy violation detected. Please log in again.",
                statusCode: StatusCodes.Status401Unauthorized);
        }

        return TypedResults.Problem(
            "Invalid refresh token",
            statusCode: StatusCodes.Status401Unauthorized);
    }



    /// <summary>
    ///     Secured Back-Channel Session Deletion.
    ///     Extracts 'sid' and 'sub' directly from token context.
    ///     Eliminates plaintext Refresh Token transmission over HTTP during logout.
    /// </summary>
    private static async Task<IResult> LogoutAsync(
        [FromServices] IAuthRevocationService revocationService,
        [FromServices] ISessionBlacklistCache blacklistCache,
        [FromServices] IOptionsMonitor<KeycloakOptions> optionsMonitor,
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        var sid = user.FindFirst("sid")?.Value;
        var sub = user.FindFirst("sub")?.Value;

        if (string.IsNullOrWhiteSpace(sid) || string.IsNullOrWhiteSpace(sub))
        {
            return TypedResults.Problem(
                "Invalid token context: missing sid or sub claims.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var keycloakOptions = optionsMonitor.CurrentValue;

        await blacklistCache.BlacklistSessionAsync(sid, keycloakOptions.ResolveSessionBlacklistTtl(), ct);

        var success = await revocationService.RevokeSessionAsync(sub, sid, ct);

        if (!success)
        {
            AuthTelemetry.Meter.CreateCounter<long>("auth.keycloak.revocation_failures").Add(1);
        }

        return TypedResults.NoContent();
    }

    private static async Task<IResult> GetActiveSessionsAsync(
        [FromServices] IAuthRevocationService revocationService,
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        var sub = user.FindFirst("sub")?.Value;
        if (string.IsNullOrWhiteSpace(sub))
        {
            return TypedResults.Problem(
                type: ErrorCodes.Unauthorized,
                title: "Authentication required",
                statusCode: StatusCodes.Status401Unauthorized);
        }

        var sessions = await revocationService.GetActiveSessionsAsync(sub, ct);
        return TypedResults.Ok(sessions);
    }

    private static async Task<IResult> RevokeSessionAsync(
        [FromRoute] string sessionId,
        [FromServices] IAuthRevocationService revocationService,
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        var sub = user.FindFirst("sub")?.Value;
        if (string.IsNullOrWhiteSpace(sub))
        {
            return TypedResults.Problem(
                type: ErrorCodes.Unauthorized,
                title: "Authentication required",
                statusCode: StatusCodes.Status401Unauthorized);
        }

        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return TypedResults.Problem(
                type: ErrorCodes.InvalidRequest,
                detail: "Session id is required.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var revoked = await revocationService.RevokeSessionAsync(sub, sessionId, ct);
        if (!revoked)
        {
            return TypedResults.NotFound();
        }

        return TypedResults.NoContent();
    }

    private static async Task<IResult> GlobalLogoutAsync(
        [FromServices] IAuthRevocationService revocationService,
        [FromServices] ISessionBlacklistCache blacklistCache,
        [FromServices] IOptionsMonitor<KeycloakOptions> optionsMonitor,
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        var sub = user.FindFirst("sub")?.Value;
        if (string.IsNullOrWhiteSpace(sub))
        {
            return TypedResults.Unauthorized();
        }

        // Blacklist current session
        var keycloakOptions = optionsMonitor.CurrentValue;
        var sid = user.FindFirst("sid")?.Value;
        if (!string.IsNullOrWhiteSpace(sid))
        {
            await blacklistCache.BlacklistSessionAsync(sid, keycloakOptions.ResolveSessionBlacklistTtl(), ct);
        }

        var success = await revocationService.RevokeAllSessionsAndBlacklistAsync(
            sub,
            (sessionId, token) => blacklistCache.BlacklistSessionAsync(
                sessionId, keycloakOptions.ResolveSessionBlacklistTtl(), token),
            ct);
        if (!success)
        {
            return TypedResults.Problem(
                type: ErrorCodes.InternalServerError,
                title: "Failed to process global logout.",
                statusCode: StatusCodes.Status500InternalServerError);
        }

        return TypedResults.NoContent();
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // DTOs (Preserved for compatibility)
    // ─────────────────────────────────────────────────────────────────────────────

    public sealed record RefreshRequest(string RefreshToken);

    public sealed record RevokeRequest(string RefreshToken);

    public sealed record TokenResponseDto(
        [property: System.Text.Json.Serialization.JsonPropertyName("access_token")] string AccessToken,
        [property: System.Text.Json.Serialization.JsonPropertyName("refresh_token")] string? RefreshToken);
}
