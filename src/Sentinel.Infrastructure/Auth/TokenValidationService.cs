using System.Security.Claims;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Security;
using Sentinel.Security.Abstractions.Session;
using Sentinel.Security.Diagnostics;

namespace Sentinel.Infrastructure.Auth;

/// <summary>
///     High-assurance token validation and session status verification service.
///     Performs dual-tier cryptographic verification (subject + session level) to prevent authorization bypass.
///     Optimized for C# 12+ and Native AOT runtime performance.
/// </summary>
public sealed class TokenValidationService
{
    private readonly ILogger<TokenValidationService> _logger;
    private readonly ISessionBlacklistCache _sessionBlacklist;
    private readonly TimeProvider _timeProvider;
    private readonly IJtiReplayCache? _replayCache;
    private readonly ISecurityEventEmitter? _securityEventEmitter;
    private readonly bool _jtiReplayEnforcementEnabled;
    private readonly ISubjectRevocationStore? _subjectRevocations;

    /// <summary>
    ///     Primary constructor with explicit dependencies injection.
    ///     The replay cache, security event emitter and feature flag are optional so that hosts that have not
    ///     opted into access-token jti single-use enforcement (FeatureFlags:Auth:JtiReplayEnforcement) keep the
    ///     previous session-blacklist-only behaviour.
    /// </summary>
    public TokenValidationService(
        ISessionBlacklistCache sessionBlacklist,
        ILogger<TokenValidationService> logger,
        TimeProvider? timeProvider = null,
        IJtiReplayCache? replayCache = null,
        ISecurityEventEmitter? securityEventEmitter = null,
        IConfiguration? configuration = null,
        ISubjectRevocationStore? subjectRevocations = null)
        : this(null, sessionBlacklist, logger, timeProvider, replayCache, securityEventEmitter, configuration,
            subjectRevocations)
    {
    }

    /// <summary>Only an explicit Development environment permits a missing replay store.</summary>
    public TokenValidationService(
        IHostEnvironment? environment,
        ISessionBlacklistCache sessionBlacklist,
        ILogger<TokenValidationService> logger,
        TimeProvider? timeProvider = null,
        IJtiReplayCache? replayCache = null,
        ISecurityEventEmitter? securityEventEmitter = null,
        IConfiguration? configuration = null,
        ISubjectRevocationStore? subjectRevocations = null)
    {
        _subjectRevocations = subjectRevocations;
        _sessionBlacklist = sessionBlacklist ?? throw new ArgumentNullException(nameof(sessionBlacklist));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _replayCache = replayCache;
        _securityEventEmitter = securityEventEmitter;
        _jtiReplayEnforcementEnabled = bool.Parse(configuration?["FeatureFlags:Auth:JtiReplayEnforcement"] ?? "false");
        if (_jtiReplayEnforcementEnabled && replayCache is null && environment?.IsDevelopment() != true)
        {
            throw new InvalidOperationException("FeatureFlags:Auth:JtiReplayEnforcement requires IJtiReplayCache outside Development.");
        }
    }

    /// <summary>
    ///     Performs atomic, parallel verification of token expiration and session blacklist status.
    /// </summary>
    /// <returns>A ValueTask containing the outcome of the token validation.</returns>
    public async ValueTask<TokenValidationOutcome> ValidateAsync(
        ClaimsPrincipal principal,
        HttpContext context,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(principal);

        try
        {
            var expClaim = principal.FindFirst("exp");
            if (expClaim is null || string.IsNullOrWhiteSpace(expClaim.Value))
            {
                _logSecurityWarning(_logger, "Missing required exp claim.", null);
                return TokenValidationOutcome.Fail("Missing required exp claim.");
            }

            if (!long.TryParse(expClaim.Value, out var expUnix))
            {
                _logSecurityWarning(_logger, "Invalid exp claim format.", null);
                return TokenValidationOutcome.Fail("Invalid exp claim.");
            }

            var expTime = DateTimeOffset.FromUnixTimeSeconds(expUnix);
            if (expTime <= _timeProvider.GetUtcNow())
            {
                _logSecurityWarning(_logger, "Submitted token has expired.", null);
                return TokenValidationOutcome.Fail("Token is already expired.");
            }

            var sub = principal.FindFirst("sub")?.Value;
            var sid = principal.FindFirst("sid")?.Value;

            var subjectCheckTask = Task.FromResult(false);
            var sessionCheckTask = Task.FromResult(false);
            var revokedBeforeTask = Task.FromResult<DateTimeOffset?>(null);

            if (!string.IsNullOrWhiteSpace(sub))
            {
                subjectCheckTask = _sessionBlacklist.IsBlacklistedAsync(sub, ct);
                if (_subjectRevocations is not null)
                {
                    revokedBeforeTask = _subjectRevocations.GetTokensRevokedBeforeAsync(sub, ct);
                }
            }

            if (!string.IsNullOrWhiteSpace(sid))
            {
                sessionCheckTask = _sessionBlacklist.IsBlacklistedAsync(sid, ct);
            }

            await Task.WhenAll(subjectCheckTask, sessionCheckTask, revokedBeforeTask).ConfigureAwait(false);

            if (await subjectCheckTask)
            {
                _logSecurityAlert(_logger, "Subject (user) globally revoked or locked.", null);
                return TokenValidationOutcome.Fail("User account has been globally revoked or locked.");
            }

            if (await revokedBeforeTask is { } revokedBefore && IssuedAtOrBefore(principal, revokedBefore))
            {
                _logSecurityAlert(_logger, "Token was issued before the subject's last global logout.", null);
                return TokenValidationOutcome.Fail("Session has been terminated.");
            }

            if (_jtiReplayEnforcementEnabled && _replayCache is not null)
            {
                var jti = principal.FindFirst("jti")?.Value;
                if (string.IsNullOrWhiteSpace(jti))
                {
                    _logSecurityWarning(_logger, "Missing jti claim.", null);
                    return TokenValidationOutcome.Fail("Token is missing a jti claim.");
                }

                bool replayDetected;
                try
                {
                    // Fail-closed: consumes the jti atomically; false means the jti was already used (replay).
                    replayDetected = !await _replayCache.TryMarkUsedAsync(jti, expTime, ct).ConfigureAwait(false);
                }
                catch (ReplayCacheUnavailableException ex)
                {
                    _logCriticalFailure(_logger, "Fail-closed triggered due to replay cache unavailability.", ex);
                    return TokenValidationOutcome.Fail(ex);
                }

                if (replayDetected)
                {
                    var clientId = principal.FindFirst("azp")?.Value ?? principal.FindFirst("client_id")?.Value;
                    _securityEventEmitter?.EmitTokenReplay(
                        jti,
                        principal.FindFirst("sub")?.Value,
                        clientId,
                        SecurityContextHasher.HashIp(context));
                    _logSecurityAlert(_logger, "Token replay detected (jti already consumed).", null);
                    return TokenValidationOutcome.Fail("Token replay detected.");
                }
            }

            if (!await sessionCheckTask)
            {
                return TokenValidationOutcome.Success;
            }

            _logSecurityAlert(_logger, "Session identifier is blacklisted.", null);
            return TokenValidationOutcome.Fail("Session has been terminated.");

        }
        catch (SessionBlacklistUnavailableException ex)
        {
            _logCriticalFailure(_logger, "Fail-closed triggered due to session store unavailability.", ex);
            return TokenValidationOutcome.Fail(ex);
        }
    }

    /// <summary>
    ///     True when the token's <c>iat</c> is at or before <paramref name="revokedBefore" />. A token without a
    ///     readable <c>iat</c> cannot prove it was issued after the revocation and is treated as revoked.
    /// </summary>
    private static bool IssuedAtOrBefore(ClaimsPrincipal principal, DateTimeOffset revokedBefore)
    {
        var iat = principal.FindFirst("iat")?.Value;
        if (!long.TryParse(iat, System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture, out var issuedAt))
        {
            return true;
        }

        // iat has whole-second precision: a token issued in the same second as the logout is revoked.
        return issuedAt <= revokedBefore.ToUnixTimeSeconds();
    }

    #region High-Performance Logging (Zero-Allocation Logging Messages)

    private static readonly Action<ILogger, string, Exception?> _logSecurityWarning =
        LoggerMessage.Define<string>(LogLevel.Warning, new EventId(3001, "TokenValidationWarning"),
            "Security boundary warning: {Reason}");

    private static readonly Action<ILogger, string, Exception?> _logSecurityAlert =
        LoggerMessage.Define<string>(LogLevel.Critical, new EventId(3002, "TokenRevocationAlert"),
            "SECURITY ALERT: {Reason}");

    private static readonly Action<ILogger, string, Exception?> _logCriticalFailure =
        LoggerMessage.Define<string>(LogLevel.Error, new EventId(3003, "TokenValidationCriticalFailure"),
            "Critical operational failure: {Reason}");

    #endregion
}

/// <summary>
///     Represents the outcome of a token validation operation.
/// </summary>
public sealed record TokenValidationOutcome(bool IsSuccess, string? FailureReason, Exception? FailureException)
{
    public static TokenValidationOutcome Success { get; } = new(true, null, null);
    public static TokenValidationOutcome Fail(string failureReason) => new(false, failureReason, null);
    public static TokenValidationOutcome Fail(Exception failureException) => new(false, null, failureException);
}
