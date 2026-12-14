using System.Security.Claims;
using System.Security.Cryptography;
using Sentinel.Security.Abstractions.Nonce;
using Microsoft.AspNetCore.Mvc;
using Sentinel.Application.Auth;
using Sentinel.Application.Auth.Rar;
using Sentinel.SdJwt;

namespace Sentinel.Sample.MinimalApi.Endpoints;

#pragma warning disable CA1859

internal static class ShowcaseEndpoints
{
    public static void MapShowcaseEndpoints(this IEndpointRouteBuilder routes, string prefix)
    {
        var group = routes.MapGroup(prefix)
            .RequireAuthorization()
            .WithTags("Showcase");

        group.MapGet("/security-context", GetSecurityContext)
            .WithName($"GetSecurityContext:{prefix}")
            .Produces<SecurityContextDto>()
            .Produces(StatusCodes.Status401Unauthorized);

        group.MapPost("/profile/nonce", IssueNonceAsync).AllowAnonymous();

        group.MapGet("/profile", GetProfileAsync)
            .AllowAnonymous()
            .WithName($"GetProfile:{prefix}")
            .Produces(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden);

        group.MapGet("/test/protected", GetProtected)
            .WithName($"GetProtected:{prefix}")
            .Produces(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized);

        group.MapGet("/test/step-up", GetStepUp)
            .RequireAuthorization(Policies.RequireAcr3)
            .WithName($"GetStepUp:{prefix}")
            .Produces(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized);
    }

    private static IResult GetSecurityContext(HttpContext context)
    {
        var sub = context.User.FindFirst("sub")?.Value;
        if (string.IsNullOrWhiteSpace(sub))
        {
            return TypedResults.Unauthorized();
        }

        var acr = context.User.FindFirst("acr")?.Value ?? "unknown";
        var dpopJkt = context.Items.TryGetValue("dpop.jkt", out var value)
            ? value?.ToString() ?? "missing"
            : "missing";

        var authorizationDetailsCount = context.User.GetAuthorizationDetails().Length;

        return TypedResults.Ok(new SecurityContextDto(
            sub,
            acr,
            dpopJkt,
            authorizationDetailsCount,
            context.TraceIdentifier));
    }

    private static async Task<IResult> IssueNonceAsync(HttpContext context,
        [FromServices] IDpopNonceStore store, CancellationToken cancellationToken)
    {
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await store.SetNonceAsync("sdjwt:" + nonce, nonce, DateTimeOffset.UtcNow.AddMinutes(2), cancellationToken);
        context.Response.Headers.CacheControl = "no-store";
        return TypedResults.Text(nonce);
    }

    private static async Task<IResult> GetProfileAsync(
        [FromServices] IDpopNonceStore store,
        [FromServices] IConfiguration configuration,
        HttpContext context,
        [FromServices] SdJwtPresenter presenter,
        CancellationToken cancellationToken)
    {
        var authHeader = context.Request.Headers.Authorization.ToString();
        if (authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            var bearerToken = authHeader["Bearer ".Length..].Trim();
            if (bearerToken.Contains('~', StringComparison.Ordinal))
            {
                var nonce = context.Request.Headers["X-SD-JWT-Nonce"].ToString();
                if (nonce.Length != 64 || !nonce.All(char.IsAsciiHexDigit))
                    return TypedResults.Unauthorized();

                var verification = await presenter.VerifyPresentationAsync(
                    bearerToken,
                    configuration["Keycloak:Audience"]!,
                    nonce,
                    cancellationToken);

                if (!verification.IsValid || verification.Principal is null ||
                    !await store.ConsumeNonceIfMatchesAsync("sdjwt:" + nonce, nonce, cancellationToken))
                {
                    return TypedResults.Unauthorized();
                }

                var claims = verification.Principal.Claims
                    .GroupBy(c => c.Type, StringComparer.Ordinal)
                    .ToDictionary(
                        group => group.Key,
                        group => group.Last().Value,
                        StringComparer.Ordinal);

                return TypedResults.Ok(claims);
            }
        }

        if (context.User.Identity?.IsAuthenticated != true)
        {
            return TypedResults.Unauthorized();
        }

        if (!HasScope(context.User, "profile"))
        {
            return TypedResults.Forbid();
        }

        return TypedResults.Ok(new UserProfileDto(
            context.User.FindFirst("sub")?.Value,
            context.User.FindFirst("acr")?.Value));
    }

    private static IResult GetProtected(HttpContext context) =>
        TypedResults.Ok(new ProtectedTestResponseDto(
            context.User.FindFirst("sub")?.Value,
            context.User.FindFirst("acr")?.Value));

    private static IResult GetStepUp(HttpContext context) =>
        TypedResults.Ok(new ProtectedTestResponseDto(
            context.User.FindFirst("sub")?.Value,
            "acr3"));

    private static bool HasScope(ClaimsPrincipal user, string scope)
    {
        var scopeClaim = user.FindFirst("scope")?.Value;
        if (string.IsNullOrWhiteSpace(scopeClaim))
        {
            return false;
        }

        return scopeClaim
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Contains(scope, StringComparer.Ordinal);
    }
}

#pragma warning restore CA1859

public sealed record SecurityContextDto(
    string Subject,
    string Acr,
    string DpopJkt,
    int AuthorizationDetailsCount,
    string TraceId);

public sealed record UserProfileDto(
    [property: System.Text.Json.Serialization.JsonPropertyName("sub")] string? Sub,
    [property: System.Text.Json.Serialization.JsonPropertyName("acr")] string? Acr);

public sealed record ProtectedTestResponseDto(
    [property: System.Text.Json.Serialization.JsonPropertyName("subject")] string? Subject,
    [property: System.Text.Json.Serialization.JsonPropertyName("assuranceLevel")] string? AssuranceLevel);
