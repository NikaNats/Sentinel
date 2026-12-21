namespace Sentinel.Security.Diagnostics;

/// <summary>
///     Emits security events (authentication failures, token replays, session revocation) with structured logging and
///     telemetry.
///     Enforces GDPR/FedRAMP privacy-preserving hashing to prevent persistent identifier leaks in logs and metrics.
/// </summary>
public sealed class SecurityEventEmitter(
    ILogger<SecurityEventEmitter> logger,
    IPrivacyPreservingHasher privacyHasher)
    : ISecurityEventEmitter
{
    /// <summary>
    ///     Structured log message for token replay alerts.
    /// </summary>
    private static readonly Action<ILogger, string, string, string, string, string, Exception?> TokenReplayAlert =
        LoggerMessage.Define<string, string, string, string, string>(
            LogLevel.Critical,
            new EventId(1001, "TokenReplay"),
            "TOKEN_REPLAY_ALERT: Replayed jti {Jti} detected for sub {Sub}, client {ClientId} from IP Hash {IpHash}. CorrelationId={CorrelationId}");

    /// <summary>
    ///     Structured log message for DPoP validation failures.
    /// </summary>
    private static readonly Action<ILogger, string, string, string, string, Exception?> DpopFailureEvent =
        LoggerMessage.Define<string, string, string, string>(
            LogLevel.Warning,
            new EventId(1002, "DpopFailure"),
            "DPOP_FAILURE: Validation failed due to '{Reason}' for thumbprint {Thumbprint} from IP Hash {IpHash}. CorrelationId={CorrelationId}");

    /// <summary>
    ///     Structured log message for session revocation.
    /// </summary>
    private static readonly Action<ILogger, string, string, string, Exception?> SessionRevokedEvent =
        LoggerMessage.Define<string, string, string>(
            LogLevel.Warning,
            new EventId(1003, "SessionRevoked"),
            "SESSION_REVOKED: sessionId {SessionId} for sub {Sub}. CorrelationId={CorrelationId}");

    /// <summary>
    ///     Structured log message for configuration changes.
    /// </summary>
    private static readonly Action<ILogger, string, string, string, string, Exception?> ConfigChangeEvent =
        LoggerMessage.Define<string, string, string, string>(
            LogLevel.Information,
            new EventId(1004, "ConfigChange"),
            "CONFIG_CHANGE: component {Component}, changeType {ChangeType}, details {Details}. CorrelationId={CorrelationId}");

    /// <summary>
    ///     Emits a token replay event with structured logging and metrics.
    /// </summary>
    public void EmitTokenReplay(string jti, string? sub, string? clientId, string ipHash)
    {
        AuthTelemetry.TokenReplays.Add(1);

        TokenReplayAlert(
            logger,
            SafeHash(jti),
            string.IsNullOrWhiteSpace(sub) ? "OPAQUE" : SafeHash(sub),
            string.IsNullOrWhiteSpace(clientId) ? "UNKNOWN" : SafeHash(clientId),
            ipHash,
            GetCorrelationId(),
            null);
    }

    /// <summary>
    ///     Emits a DPoP validation failure structured log (SIEM audit trail).
    ///     NOTE: auth.dpop.failures is deliberately NOT incremented here - the counter is
    ///     owned exclusively by DpopValidationMiddleware, which attributes the failure
    ///     reason tag. A second increment site would double-count every failure.
    /// </summary>
    public void EmitDpopValidationFailure(string thumbprint, string reason, string ipHash)
    {
        DpopFailureEvent(
            logger,
            reason,
            SafeHash(thumbprint),
            ipHash,
            GetCorrelationId(),
            null);
    }

    /// <summary>
    ///     Emits a session revocation event.
    /// </summary>
    public void EmitSessionRevoked(string sessionId, string? sub) =>
        SessionRevokedEvent(
            logger,
            SafeHash(sessionId),
            string.IsNullOrWhiteSpace(sub) ? "OPAQUE" : SafeHash(sub),
            GetCorrelationId(),
            null);

    /// <summary>
    ///     Emits a configuration change event for audit trails.
    /// </summary>
    public void EmitConfigurationChange(string component, string changeType, string details) =>
        ConfigChangeEvent(logger, component, changeType, details, GetCorrelationId(), null);

    /// <summary>
    ///     Hashes an identifier for logging. If the privacy key is unavailable the identifier is
    ///     replaced with a placeholder rather than logged in clear or dropping the security event.
    /// </summary>
    private string SafeHash(string value)
    {
        try
        {
            return privacyHasher.Hash(value);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return "UNAVAILABLE";
        }
    }

    /// <summary>
    ///     Gets the correlation ID from the current Activity (W3C Trace Context).
    ///     CorrelationIdMiddleware propagates the X-Correlation-ID header under the "correlationId"
    ///     baggage key; the dotted "correlation.id" key is honoured for legacy emitters.
    /// </summary>
    private static string GetCorrelationId()
    {
        var activity = Activity.Current;
        if (activity == null)
        {
            return "NO_TRACE";
        }

        var correlationId = activity.GetBaggageItem("correlationId");
        if (string.IsNullOrWhiteSpace(correlationId))
        {
            correlationId = activity.GetBaggageItem("correlation.id");
        }

        return correlationId ?? activity.Id ?? "NO_TRACE";
    }
}
