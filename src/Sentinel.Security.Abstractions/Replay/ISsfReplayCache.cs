namespace Sentinel.Security.Abstractions.Replay;

/// <summary>Resumable delivery for ordered events in one signed SET.</summary>
public interface ISsfReplayCache : IJtiReplayCache
{
    /// <summary>
    ///     Returned by <see cref="BeginAsync" /> for a SET that was already processed in full. The receiver
    ///     acknowledges it again without repeating its effects (RFC 8935 section 2).
    /// </summary>
    const int Completed = int.MaxValue;

    /// <summary>
    ///     Returns the index of the next event to process, or <see cref="Completed" />. A null result denotes a
    ///     conflicting SET (same issuer and <c>jti</c>, different content) or an expired one.
    /// </summary>
    Task<int?> BeginAsync(string key, string digest, string owner, DateTimeOffset expiry, CancellationToken ct);

    /// <summary>Persist progress and either renew the lease or release it for retry.</summary>
    Task CheckpointAsync(string key, string owner, int next, bool release, bool completed, CancellationToken ct);
}
