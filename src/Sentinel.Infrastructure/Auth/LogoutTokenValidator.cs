using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Application.Common.Abstractions;

namespace Sentinel.Infrastructure.Auth;

internal sealed class LogoutTokenValidator(
    IOptionsMonitor<JwtBearerOptions> jwtOptionsMonitor,
    ILogger<LogoutTokenValidator> logger,
    IOptions<LogoutTokenOptions>? logoutOptions = null) : ILogoutTokenValidator
{
    private static readonly JsonWebTokenHandler TokenHandler = new();

    public async Task<LogoutTokenClaims?> ValidateAsync(string logoutToken, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(logoutToken))
        {
            return null;
        }

        var jwtOptions = jwtOptionsMonitor.Get(JwtBearerDefaults.AuthenticationScheme);
        var validationParameters = jwtOptions.TokenValidationParameters.Clone();
        validationParameters.ValidateLifetime = true;
        validationParameters.ClockSkew = TimeSpan.Zero;

        // A logout token is addressed to the client that holds the session, which need not be the API's audience.
        // The override applies to logout tokens only; access tokens keep the API audience.
        if (!string.IsNullOrWhiteSpace(logoutOptions?.Value.Audience))
        {
            validationParameters.ValidAudience = logoutOptions.Value.Audience;
            validationParameters.ValidAudiences = null;
        }

        // Hosts that configure an Authority keep the issuer's signing keys in the JwtBearer configuration
        // manager, not in TokenValidationParameters. JwtBearerHandler attaches them per request; do the same
        // here, otherwise every logout token fails signature validation and no session is ever revoked.
        if (validationParameters.ConfigurationManager is null && jwtOptions.ConfigurationManager is { } metadata)
        {
            if (metadata is BaseConfigurationManager baseManager)
            {
                validationParameters.ConfigurationManager = baseManager;
            }
            else
            {
                var configuration = await metadata.GetConfigurationAsync(ct);
                validationParameters.IssuerSigningKeys =
                    (validationParameters.IssuerSigningKeys ?? []).Concat(configuration.SigningKeys);
            }
        }

        var validationResult = await TokenHandler.ValidateTokenAsync(logoutToken, validationParameters);
        if (!validationResult.IsValid || validationResult.SecurityToken is not JsonWebToken jwt)
        {
            logger.LogWarning("Back-channel logout token validation failed.");
            return null;
        }

        if (jwt.TryGetPayloadValue("nonce", out string? _))
        {
            logger.LogWarning("Back-channel logout token contains forbidden nonce claim.");
            return null;
        }

        if (!jwt.TryGetPayloadValue("events", out JsonElement events)
            || !events.TryGetProperty("http://schemas.openid.net/event/backchannel-logout", out _))
        {
            logger.LogWarning("Back-channel logout token missing required events claim.");
            return null;
        }

        // OpenID Connect Back-Channel Logout 1.0, section 2.4: the token contains sid, sub, or both.
        var sid = jwt.TryGetPayloadValue("sid", out string? sidValue) && !string.IsNullOrWhiteSpace(sidValue)
            ? sidValue
            : null;
        var sub = jwt.TryGetPayloadValue("sub", out string? subValue) && !string.IsNullOrWhiteSpace(subValue)
            ? subValue
            : null;

        if (sid is null && sub is null)
        {
            logger.LogWarning("Back-channel logout token carries neither sid nor sub.");
            return null;
        }

        // iat tells when the identity provider ended the session. A replayed token must not revoke a session
        // that started after that moment, so the subject-wide revocation is anchored to it.
        DateTimeOffset? issuedAt = jwt.IssuedAt > DateTime.UnixEpoch
            ? new DateTimeOffset(DateTime.SpecifyKind(jwt.IssuedAt, DateTimeKind.Utc))
            : null;

        return new LogoutTokenClaims(sid, sub, issuedAt);
    }
}