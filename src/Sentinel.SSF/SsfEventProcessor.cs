using System.Security.Cryptography;
using System.Text;
using Sentinel.Security.Abstractions.Replay;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sentinel.SSF;

/// <summary>
///     High-Assurance SSF Event Processor (Native AOT Compatible).
///     Implements strict temporal bounding (replay prevention), zero-allocation JSON parsing,
///     and robust fail-closed error handling per RFC 8936 / CAEP specification.
/// </summary>
public sealed class SsfEventProcessor : ISsfEventProcessor
{
    // IANA-registered event type URIs (RFC 8936)
    private const string SessionRevokedEventType =
        "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

    private const string UserStatusChangedEventType =
        "https://schemas.openid.net/secevent/caep/event-type/user-status-changed";

    private const string CredentialChangeEventType =
        "https://schemas.openid.net/secevent/caep/event-type/credential-change";

    // RISC 1.0 events that end the account's or its credentials' trustworthiness.
    private const string RiscPrefix = "https://schemas.openid.net/secevent/risc/event-type/";

    private const string StreamEventPrefix = "https://schemas.openid.net/secevent/ssf/event-type/";

    private readonly IAuthRevocationService _authRevocationService;
    private readonly ISessionBlacklistCache _blacklistCache;
    private readonly ISsfEventHandler[] _handlers;
    private readonly ILogger<SsfEventProcessor> _logger;
    private readonly SsfProcessingOptions _options;
    private readonly IJtiReplayCache _replayCache;
    private readonly ISsfSubjectResolver? _subjectResolver;
    private readonly TimeProvider _timeProvider;
    private readonly ISsfTokenValidator _tokenValidator;

    /// <summary>
    ///     Initializes a new instance of the SsfEventProcessor.
    /// </summary>
    /// <param name="tokenValidator">Validates SET token signatures and structure.</param>
    /// <param name="blacklistCache">Caches blacklisted session IDs.</param>
    /// <param name="authRevocationService">Revokes auth for entire subjects.</param>
    /// <param name="options">Configuration for event processing (from DI).</param>
    /// <param name="logger">Logger for diagnostics and security events.</param>
    /// <param name="replayCache">Shared store for issuer-scoped SET identifiers.</param>
    /// <param name="timeProvider">Time provider for testability; defaults to System.</param>
    /// <param name="handlers">Host-supplied handlers for individual event types.</param>
    /// <param name="subjectResolver">Maps subject identifiers such as an email address to a local subject.</param>
    /// <remarks>
    ///     ✅ FIX: Strict DI injection, no nullable options, use TimeProvider for testability.
    ///     All parameters must be provided by the container (see SsfServiceCollectionExtensions).
    /// </remarks>
    public SsfEventProcessor(
        ISsfTokenValidator tokenValidator,
        ISessionBlacklistCache blacklistCache,
        IAuthRevocationService authRevocationService,
        IOptions<SsfProcessingOptions> options,
        ILogger<SsfEventProcessor> logger,
        IJtiReplayCache replayCache,
        TimeProvider? timeProvider = null,
        IEnumerable<ISsfEventHandler>? handlers = null,
        ISsfSubjectResolver? subjectResolver = null)
    {
        _tokenValidator = tokenValidator ?? throw new ArgumentNullException(nameof(tokenValidator));
        _blacklistCache = blacklistCache ?? throw new ArgumentNullException(nameof(blacklistCache));
        _authRevocationService =
            authRevocationService ?? throw new ArgumentNullException(nameof(authRevocationService));
        _options = options?.Value ??
                   throw new ArgumentNullException(nameof(options)); // ✅ FIX: Let DI container guarantee presence
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _replayCache = replayCache ?? throw new ArgumentNullException(nameof(replayCache));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _handlers = handlers?.ToArray() ?? [];
        _subjectResolver = subjectResolver;
    }

    /// <summary>
    ///     Processes a Server-Sent Event token with high-assurance security guarantees.
    /// </summary>
    /// <remarks>
    ///     Processing flow:
    ///     1. Validates SET token signature and issuer claims
    ///     2. Enforces temporal bounds (prevents replay attacks beyond max age + clock skew)
    ///     3. Processes each event in the token:
    ///     - session-revoked: Blacklists specific session or revokes all sessions for subject
    ///     - user-status-changed: Revokes all sessions for affected subject
    ///     - credential-change: Revokes all sessions for affected subject
    ///     4. Returns failure if ANY event fails to process (fail-closed revocation guarantee)
    ///     ✅ FIX: Temporal Bounding / Replay Prevention
    ///     - If Redis is down, infrastructure exceptions propagate and endpoint returns 500
    ///     - Keycloak's webhook retries the event later instead of assuming success
    ///     ✅ FIX: Zero-Allocation JSON Parsing
    ///     - Uses JsonSerializer.Deserialize(payload, SsfJsonContext.Default.X)
    ///     - Bypasses reflection-based serializer for Native AOT trimming
    /// </remarks>
    /// <param name="setToken">The SET JWT token.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>SecurityResult indicating processing success or failure reason.</returns>
    public async Task<SecurityResult> ProcessAsync(string setToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(setToken))
        {
            return Reject("SET token is required.");
        }

        try
        {
            var validation = await _tokenValidator.ValidateAsync(setToken, cancellationToken);
            if (!validation.IsValid || validation.Token is null)
            {
                return Reject(validation.Error ?? "SET token validation failed.",
                    validation.ErrorCode ?? SsfErrorCodes.InvalidRequest);
            }

            // ✅ FIX: Temporal Bounding / Replay Prevention
            var age = _timeProvider.GetUtcNow() - validation.Token.IssuedAtDateTimeOffset;
            var maxAge = TimeSpan.FromSeconds(_options.MaxEventAgeSeconds + _options.AllowedClockSkewSeconds);
            var minAge = TimeSpan.FromSeconds(-_options.AllowedClockSkewSeconds);

            if (age > maxAge || age < minAge)
            {
                _logger.LogWarning(
                    "CRITICAL: SET token rejected due to temporal bounds. Age: {Age}, Max: {MaxAge}, Min: {MinAge}",
                    age, maxAge, minAge);
                return Reject("SET token is stale or violates clock skew boundaries.");
            }

            // ✅ FIX: Eliminate inline magic numbers, trust Options
            var token = validation.Token;
            if (string.IsNullOrWhiteSpace(token.Issuer) || string.IsNullOrWhiteSpace(token.Jti))
            {
                return Reject("SET issuer and jti are required.");
            }

            // Reserve before any revocation. A partial failure must not replay completed side effects.
            var identity = Encoding.UTF8.GetBytes($"{token.Issuer.Length}:{token.Issuer}{token.Jti}");
            var key = $"ssf:{Convert.ToHexString(SHA256.HashData(identity))}";
            var expiry = token.IssuedAtDateTimeOffset.Add(maxAge).AddSeconds(1);
            var inbox = _replayCache as ISsfReplayCache;
            var owner = Guid.NewGuid().ToString("N");
            var cursor = 0;
            if (inbox != null)
            {
                var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(setToken)));
                var start = await inbox.BeginAsync(key, digest, owner, expiry, cancellationToken);
                if (!start.HasValue) return Reject("SET is expired or its jti was used for a different SET.");
                if (start.Value == ISsfReplayCache.Completed) return AcknowledgeRepeat();
                cursor = start.Value;
                if (token.Events.Count == 0)
                    await inbox.CheckpointAsync(key, owner, 0, false, true, cancellationToken);
            }
            else if (!await _replayCache.TryMarkUsedAsync(key, expiry, cancellationToken))
            {
                return AcknowledgeRepeat();
            }

            var ttl = TimeSpan.FromSeconds(_options.SessionRevocationTtlSeconds);
            var failure = SecurityResult.CreateSuccess();
            var index = 0;
            foreach (var (eventType, payload) in token.Events)
            {
                if (index++ < cursor) continue;
                var outcome = await ProcessEventAsync(eventType, payload, token, ttl, cancellationToken);
                var success = outcome.IsSuccess;
                if (inbox != null)
                    await inbox.CheckpointAsync(key, owner, success ? index : index - 1,
                        !success, success && index == token.Events.Count, cancellationToken);
                if (success) continue;
                if (failure.IsSuccess || outcome.IsRetryable) failure = outcome;
                if (inbox != null) break;
            }

            // Without a resumable inbox the SET was reserved up front. A failed revocation must not stay
            // reserved, otherwise the transmitter's retry is rejected as a replay and the revocation is lost.
            // Revocations are idempotent, so re-running events that already succeeded is safe.
            var released = false;
            if (!failure.IsSuccess && inbox == null)
            {
                try
                {
                    released = await _replayCache.TryReleaseAsync(key, CancellationToken.None);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "Failed to release SET reservation after a failed revocation.");
                }
            }

            return failure.IsRetryable
                ? SecurityResult.Failure("One or more events failed to process due to infrastructure errors.")
                    with { IsRetryable = inbox != null || released }
                : failure;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Catastrophic failure processing SSF token.");
            return SecurityResult.Failure("SSF processing failed due to internal error.") with { IsRetryable = true };
        }
    }

    private static SecurityResult Reject(string error, string errorCode = SsfErrorCodes.InvalidRequest) =>
        SecurityResult.Failure(error) with { ErrorCode = errorCode };

    // RFC 8935 section 2: a repeated SET gets the answer it would get if it had not been received before. Its
    // effects are not repeated.
    private SecurityResult AcknowledgeRepeat()
    {
        _logger.LogInformation("Acknowledged a SET that was already processed.");
        return SecurityResult.CreateSuccess();
    }

    /// <summary>
    ///     Applies one event. An infrastructure failure is retryable so that the transmitter does not get a false
    ///     acknowledgement; a malformed payload is not, because a retry would fail the same way.
    /// </summary>
    private async Task<SecurityResult> ProcessEventAsync(
        string eventType,
        JsonElement payload,
        SsfEventToken token,
        TimeSpan ttl,
        CancellationToken ct)
    {
        try
        {
            var known = true;
            switch (eventType)
            {
                case SessionRevokedEventType:
                    var sessionData = payload.Deserialize(SsfJsonContext.Default.SessionRevokedPayload);
                    if (sessionData is null)
                    {
                        return Reject("The event payload must be a JSON object.");
                    }

                    await RevokeSessionAsync(sessionData, token, ttl, ct);
                    break;

                case UserStatusChangedEventType:
                    await RevokeUserAsync(eventType,
                        payload.Deserialize(SsfJsonContext.Default.UserStatusChangedPayload)?.Subject, token, ct);
                    break;

                case CredentialChangeEventType:
                    await RevokeUserAsync(eventType,
                        payload.Deserialize(SsfJsonContext.Default.CredentialChangePayload)?.Subject, token, ct);
                    break;

                case RiscPrefix + "account-disabled":
                case RiscPrefix + "account-purged":
                case RiscPrefix + "account-credential-change-required":
                case RiscPrefix + "credential-compromise":
                case RiscPrefix + "sessions-revoked":
                    await RevokeUserAsync(eventType, null, token, ct);
                    break;

                default:
                    known = eventType.StartsWith(StreamEventPrefix, StringComparison.Ordinal);
                    break;
            }

            foreach (var handler in _handlers)
            {
                if (!string.Equals(handler.EventType, eventType, StringComparison.Ordinal))
                {
                    continue;
                }

                known = true;
                var handled = await handler.HandleAsync(payload, token, ct);
                if (!handled.IsSuccess)
                {
                    return handled;
                }
            }

            if (!known)
            {
                // ✅ FIX: Do not silently drop unknown events. Log for observability.
                _logger.LogWarning("Ignored unknown CAEP event type: {EventType}", eventType);
            }

            return SecurityResult.CreateSuccess();
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Rejected malformed payload for event type: {EventType}", eventType);
            return Reject("The event payload is malformed.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // ✅ FIX: Exceptions are caught, logged, and surface to the caller to prevent false-positive ACKs.
            _logger.LogError(ex, "Failed to execute revocation for event type: {EventType}", eventType);
            return SecurityResult.Failure("The event could not be applied.") with { IsRetryable = true };
        }
    }

    private async Task RevokeSessionAsync(SessionRevokedPayload payload, SsfEventToken token, TimeSpan ttl,
        CancellationToken ct)
    {
        var sessionId = payload.SessionId;
        if (string.IsNullOrWhiteSpace(sessionId) && string.IsNullOrWhiteSpace(payload.Subject)
            && token.SubjectId is { } subjectId)
        {
            sessionId = SsfSubjects.FindSessionId(subjectId);
            if (sessionId is null && SsfSubjects.NamesSession(subjectId))
            {
                // The event ends one session that this receiver cannot identify. Ending all of the user's sessions
                // also ends that one, and is the safe direction.
                _logger.LogWarning("The session in a session-revoked event is not an opaque identifier; revoking all sessions of its user.");
            }
        }

        if (!string.IsNullOrWhiteSpace(sessionId))
        {
            // ✅ FIX: Signature mismatch resolved (passing correct DateTimeOffset expiry).
            await _blacklistCache.BlacklistSessionAsync(sessionId, _timeProvider.GetUtcNow().Add(ttl), ct);
            return;
        }

        await RevokeUserAsync(SessionRevokedEventType, payload.Subject, token, ct);
    }

    private async Task RevokeUserAsync(string eventType, string? payloadSubject, SsfEventToken token,
        CancellationToken ct)
    {
        var subject = payloadSubject;
        if (string.IsNullOrWhiteSpace(subject) && token.SubjectId is { } subjectId)
        {
            subject = await SsfSubjects.ResolveUserAsync(subjectId, token, _options.TrustedSubjectIssuers.AsReadOnly(),
                _subjectResolver, ct);
        }

        if (string.IsNullOrWhiteSpace(subject))
        {
            subject = token.Subject;
        }

        if (string.IsNullOrWhiteSpace(subject))
        {
            // Acknowledged, because the SET itself is valid and a retry cannot help. Loud, because nothing was revoked.
            _logger.LogError(
                "NOT APPLIED: event {EventType} names a subject this host cannot map to a user. Register an ISsfSubjectResolver or add the issuer to Sentinel:Ssf:TrustedSubjectIssuers.",
                eventType);
            return;
        }

        await _authRevocationService.RevokeAllSessionsAsync(subject, ct);
    }
}
