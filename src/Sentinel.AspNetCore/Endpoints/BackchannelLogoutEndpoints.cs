using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sentinel.Application.Common.Abstractions;
using Sentinel.Keycloak;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Diagnostics;
using ISubjectRevocationStore = Sentinel.Security.Abstractions.Session.ISubjectRevocationStore;

namespace Sentinel.AspNetCore.Endpoints;

/// <summary>
///     OpenID Connect Backchannel Logout (OIDC Back-Channel Logout 1.0) Endpoints.
///     Implements server-initiated logout signaling for long-lived applications (web + mobile).
///     When user logs out from IdP, receives logout token POST that invalidates all user sessions.
///     Must be anonymous (endpoint doesn't authenticate caller, validates logout token JWT signature instead).
/// </summary>
internal static class BackchannelLogoutEndpoints
{
    public static void MapBackchannelLogoutEndpoints(this RouteGroupBuilder group)
    {
        var logoutGroup = group.MapGroup("/auth")
            .WithTags("OIDC Backchannel Logout")
            .ExcludeFromDescription(); // Backchannel endpoints are not documented in public API spec (OIDC Back-Channel Logout 1.0)

        logoutGroup.MapPost("/backchannel-logout", ReceiveLogoutTokenAsync)
            .AllowAnonymous()
            .Produces(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status400BadRequest)
            .WithName("BackchannelLogout");
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Route Handler
    // ─────────────────────────────────────────────────────────────────────────────

    /// <summary>
    ///     OIDC Back-Channel Logout 1.0 POST /backchannel-logout endpoint.
    ///     Validates incoming logout token and blacklists the identified session.
    ///     Returns 200 OK once the revocation is stored, 400 for an invalid token or a logout that failed,
    ///     and 503 when the revocation store is unavailable so the identity provider can retry.
    /// </summary>
    private static async Task<IResult> ReceiveLogoutTokenAsync(
        [FromForm(Name = "logout_token")] string logoutToken,
        [FromServices] ILogoutTokenValidator validator,
        [FromServices] ISessionBlacklistCache blacklistCache,
        [FromServices] IOptions<KeycloakOptions> options,
        [FromServices] ILoggerFactory loggerFactory,
        HttpContext httpContext,
        CancellationToken ct)
    {
        var logger = loggerFactory.CreateLogger(nameof(BackchannelLogoutEndpoints));

        if (string.IsNullOrWhiteSpace(logoutToken))
        {
            return TypedResults.BadRequest();
        }

        try
        {
            var claims = await validator.ValidateAsync(logoutToken, ct);

            if (claims is null)
            {
                // OIDC Back-Channel Logout 1.0 section 2.8: a token that cannot be validated is answered with 400.
                logger.LogWarning("Invalid backchannel logout token received. Token validation failed.");
                AuthTelemetry.BackchannelLogout.Add(1, new KeyValuePair<string, object?>("result", "rejected"));
                return TypedResults.BadRequest();
            }

            var ttl = options.Value.ResolveSessionBlacklistTtl();

            if (!string.IsNullOrWhiteSpace(claims.SessionId))
            {
                await blacklistCache.BlacklistSessionAsync(claims.SessionId, ttl, ct);
                logger.LogInformation(
                    "Session blacklisted via backchannel logout. Session reference {SessionRef}.",
                    Reference(claims.SessionId));
                AuthTelemetry.BackchannelLogout.Add(1, new KeyValuePair<string, object?>("result", "accepted"));
                return TypedResults.Ok();
            }

            // sub without sid: the user was logged out of every session at the IdP. Their session ids are no
            // longer known, so revoke every token issued up to now; tokens from a later login keep working.
            var subjectRevocations = httpContext.RequestServices.GetService<ISubjectRevocationStore>();
            if (subjectRevocations is null)
            {
                logger.LogError(
                    "Back-channel logout without sid cannot be honoured: no ISubjectRevocationStore is registered.");
                return TypedResults.BadRequest();
            }

            // Anchor to the logout token's iat: a replayed logout then cannot revoke a session that started later.
            var now = (httpContext.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System).GetUtcNow();
            var revokeBefore = claims.IssuedAt is { } issuedAt && issuedAt <= now ? issuedAt : now;
            await subjectRevocations.RevokeTokensIssuedBeforeAsync(claims.Subject!, revokeBefore, now + ttl, ct);

            logger.LogInformation(
                "All tokens of the subject revoked via backchannel logout. Subject reference {SubjectRef}, tokens issued up to {RevokeBefore:o}.",
                Reference(claims.Subject!),
                revokeBefore);
            AuthTelemetry.BackchannelLogout.Add(1, new KeyValuePair<string, object?>("result", "accepted"));
            return TypedResults.Ok();
        }
        catch (SecurityInfrastructureException ex)
        {
            logger.LogError(ex, "Backchannel logout could not persist revocation state.");
            AuthTelemetry.BackchannelLogout.Add(1, new KeyValuePair<string, object?>("result", "store_failure"));
            return TypedResults.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            AuthTelemetry.BackchannelLogout.Add(1, new KeyValuePair<string, object?>("result", "store_failure"));
            return TypedResults.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
#pragma warning disable CA1031
        catch (Exception ex)
        {
            // Section 2.8: a logout that could not be carried out is not acknowledged with 200.
            logger.LogError(ex, "Unexpected error processing backchannel logout token.");
            AuthTelemetry.BackchannelLogout.Add(1, new KeyValuePair<string, object?>("result", "error"));
            return TypedResults.BadRequest();
        }
#pragma warning restore CA1031
    }

    // A short, one-way reference lets an operator match a log line to a session or user without writing the id.
    private static string Reference(string value) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(value)))[..8]
            .ToLowerInvariant();
}
