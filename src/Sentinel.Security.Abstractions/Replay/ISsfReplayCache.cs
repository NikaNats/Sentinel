namespace Sentinel.Security.Abstractions.Replay;

/// <summary>Resumable delivery for ordered events in one signed SET.</summary>
public interface ISsfReplayCache : IJtiReplayCache
{
    /// <summary>Returns the next event index. A null result denotes a conflicting or completed SET.</summary>
    Task<int?> BeginAsync(string key, string digest, string owner, DateTimeOffset expiry, CancellationToken ct);

    /// <summary>Persist progress and either renew the lease or release it for retry.</summary>
    Task CheckpointAsync(string key, string owner, int next, bool release, bool completed, CancellationToken ct);
}
