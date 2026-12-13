namespace Sentinel.Security.Abstractions.Idempotency;

public sealed record CachedHttpResponse(int StatusCode, string ContentType, byte[] Body);

/// <summary>
/// Create a fresh lease per acquisition attempt. Only the winning lease may complete or release the key.
/// </summary>
public sealed class IdempotencyLease
{
    public IdempotencyLease(string key, string fingerprint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);
        if (fingerprint.Contains(':'))
        {
            throw new ArgumentException("Invalid fingerprint separator.", nameof(fingerprint));
        }

        Key = key;
        Fingerprint = fingerprint;
    }

    public string Key { get; }
    public string Fingerprint { get; }
    public Guid Owner { get; } = Guid.NewGuid();
}

public interface IIdempotencyStore
{
    Task<(IdempotencyAcquireResult State, CachedHttpResponse? Response)> TryAcquireAsync(
        IdempotencyLease lease,
        TimeSpan inProgressTtl,
        CancellationToken cancellationToken = default);

    Task MarkCompletedAsync(
        IdempotencyLease lease,
        CachedHttpResponse response,
        TimeSpan completedTtl,
        CancellationToken cancellationToken = default);

    Task ReleaseAsync(IdempotencyLease lease, CancellationToken cancellationToken = default);
}
