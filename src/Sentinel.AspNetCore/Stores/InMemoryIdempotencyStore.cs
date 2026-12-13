using System.Collections.Concurrent;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Abstractions.Idempotency;

namespace Sentinel.AspNetCore.Stores;

/// <summary>
///     In-memory idempotency store for hosts that do not configure a distributed backend.
/// </summary>
internal sealed class InMemoryIdempotencyStore(TimeProvider? timeProvider = null) : IIdempotencyStore
{
    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;

    public Task<(IdempotencyAcquireResult State, CachedHttpResponse? Response)> TryAcquireAsync(
        IdempotencyLease lease,
        TimeSpan inProgressTtl,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var now = _timeProvider.GetUtcNow();
            if (_entries.TryGetValue(lease.Key, out var existing))
            {
                if (existing.ExpiresAt <= now)
                {
                    _entries.TryRemove(new KeyValuePair<string, Entry>(lease.Key, existing));
                    continue;
                }

                if (existing.Lease.Fingerprint != lease.Fingerprint)
                {
                    return Task.FromResult((IdempotencyAcquireResult.Mismatch, (CachedHttpResponse?)null));
                }

                var state = existing.Response is null
                    ? IdempotencyAcquireResult.InProgress
                    : IdempotencyAcquireResult.Completed;
                return Task.FromResult((state, existing.Response));
            }

            if (_entries.TryAdd(lease.Key, new Entry(lease, null, now + inProgressTtl)))
            {
                return Task.FromResult((IdempotencyAcquireResult.Acquired, (CachedHttpResponse?)null));
            }
        }
    }

    public Task MarkCompletedAsync(
        IdempotencyLease lease,
        CachedHttpResponse response,
        TimeSpan completedTtl,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        cancellationToken.ThrowIfCancellationRequested();
        var now = _timeProvider.GetUtcNow();
        if (!_entries.TryGetValue(lease.Key, out var current) || current.Lease != lease ||
            current.ExpiresAt <= now || current.Response is not null ||
            !_entries.TryUpdate(lease.Key, new Entry(lease, response, now + completedTtl), current))
        {
            throw new IdempotencyStoreUnavailableException("Idempotency lease no longer held.");
        }

        return Task.CompletedTask;
    }

    public Task ReleaseAsync(IdempotencyLease lease, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        cancellationToken.ThrowIfCancellationRequested();
        if (_entries.TryGetValue(lease.Key, out var current) && current.Lease == lease && current.Response is null)
        {
            _entries.TryRemove(new KeyValuePair<string, Entry>(lease.Key, current));
        }

        return Task.CompletedTask;
    }

    private sealed record Entry(IdempotencyLease Lease, CachedHttpResponse? Response, DateTimeOffset ExpiresAt);
}
