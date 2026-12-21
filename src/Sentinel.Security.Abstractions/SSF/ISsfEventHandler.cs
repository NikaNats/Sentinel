using System.Text.Json;
using Sentinel.Security.Abstractions.Results;

namespace Sentinel.Security.Abstractions.SSF;

/// <summary>
///     Handles one event type of an authenticated SET. Register implementations with dependency injection to react
///     to events that Sentinel does not act on itself, such as <c>device-compliance-change</c>.
/// </summary>
/// <remarks>
///     Handlers run after Sentinel's own revocation for the same event. A delivery can be retried after a failure,
///     so a handler must tolerate running more than once for the same event.
/// </remarks>
public interface ISsfEventHandler
{
    /// <summary>Gets the event type URI this handler processes.</summary>
    string EventType { get; }

    /// <summary>
    ///     Processes the event. Return a failure with <see cref="SecurityResult.IsRetryable" /> to ask the transmitter
    ///     to deliver again, or with an <see cref="SecurityResult.ErrorCode" /> to reject the SET.
    /// </summary>
    Task<SecurityResult> HandleAsync(JsonElement payload, SsfEventToken token, CancellationToken cancellationToken);
}

/// <summary>
///     Maps subject identifiers that Sentinel cannot resolve on its own (<c>email</c>, <c>phone_number</c>,
///     <c>uri</c>, <c>did</c>, <c>account</c> or an identifier from another issuer) to the <c>sub</c> value of
///     your access tokens.
/// </summary>
public interface ISsfSubjectResolver
{
    /// <summary>Returns the local subject, or null when the identifier is unknown.</summary>
    /// <param name="subjectIdentifier">A simple RFC 9493 subject identifier object, including its <c>format</c>.</param>
    /// <param name="token">The authenticated SET that carries the identifier.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    ValueTask<string?> ResolveAsync(JsonElement subjectIdentifier, SsfEventToken token,
        CancellationToken cancellationToken);
}
