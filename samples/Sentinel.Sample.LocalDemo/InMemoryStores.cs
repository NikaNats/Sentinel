using System.Collections.Concurrent;
using Sentinel.Security.Abstractions.Nonce;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Sample.LocalDemo;

// Demo only. State lives in one process, so a second instance would accept a replayed proof and a restart
// forgets every revocation. Real services keep the Redis stores that AddSentinel registers.

internal sealed class InMemoryReplayCache(TimeProvider time) : IJtiReplayCache
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _used = new(StringComparer.Ordinal);

    public Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) =>
        Task.FromResult(_used.TryAdd(jti, expiresAt));

    public Task<bool> TryReleaseAsync(string jti, CancellationToken cancellationToken = default) =>
        Task.FromResult(_used.TryRemove(jti, out _));

    public Task CleanupExpiredAsync(CancellationToken cancellationToken = default)
    {
        foreach (var entry in _used.Where(entry => entry.Value <= time.GetUtcNow()))
        {
            _used.TryRemove(entry);
        }

        return Task.CompletedTask;
    }
}

internal sealed class InMemoryNonceStore(TimeProvider time) : IDpopNonceStore
{
    private readonly ConcurrentDictionary<string, (string Nonce, DateTimeOffset ExpiresAt)> _nonces = new(StringComparer.Ordinal);

    public Task<string?> GetNonceAsync(string thumbprint, CancellationToken cancellationToken = default) =>
        Task.FromResult(_nonces.TryGetValue(thumbprint, out var entry) && entry.ExpiresAt > time.GetUtcNow()
            ? entry.Nonce
            : null);

    public Task SetNonceAsync(string thumbprint, string nonce, DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(nonce))
        {
            _nonces.TryRemove(thumbprint, out _);
        }
        else
        {
            _nonces[thumbprint] = (nonce, expiresAt);
        }

        return Task.CompletedTask;
    }

    public Task<bool> ConsumeNonceIfMatchesAsync(string thumbprint, string expectedNonce,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(_nonces.TryGetValue(thumbprint, out var entry) &&
                        entry.ExpiresAt > time.GetUtcNow() &&
                        string.Equals(entry.Nonce, expectedNonce, StringComparison.Ordinal) &&
                        _nonces.TryRemove(KeyValuePair.Create(thumbprint, entry)));

    public Task CleanupExpiredAsync(CancellationToken cancellationToken = default)
    {
        foreach (var entry in _nonces.Where(entry => entry.Value.ExpiresAt <= time.GetUtcNow()))
        {
            _nonces.TryRemove(entry);
        }

        return Task.CompletedTask;
    }
}

internal sealed class InMemorySessionBlacklist(TimeProvider time) : ISessionBlacklistCache
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _sessions = new(StringComparer.Ordinal);

    public Task BlacklistSessionAsync(string sessionId, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        _sessions.AddOrUpdate(sessionId, expiresAt, (_, current) => current > expiresAt ? current : expiresAt);
        return Task.CompletedTask;
    }

    public Task<bool> IsBlacklistedAsync(string sessionId, CancellationToken cancellationToken = default) =>
        Task.FromResult(_sessions.TryGetValue(sessionId, out var expiresAt) && expiresAt > time.GetUtcNow());

    public Task CleanupExpiredAsync(CancellationToken cancellationToken = default)
    {
        foreach (var entry in _sessions.Where(entry => entry.Value <= time.GetUtcNow()))
        {
            _sessions.TryRemove(entry);
        }

        return Task.CompletedTask;
    }
}

internal sealed class InMemorySubjectRevocations(TimeProvider time) : ISubjectRevocationStore
{
    private readonly ConcurrentDictionary<string, (DateTimeOffset Before, DateTimeOffset RetainUntil)> _subjects =
        new(StringComparer.Ordinal);

    public Task RevokeTokensIssuedBeforeAsync(string subject, DateTimeOffset revokedBefore, DateTimeOffset retainUntil,
        CancellationToken cancellationToken = default)
    {
        _subjects.AddOrUpdate(subject, (revokedBefore, retainUntil), (_, current) => (
            current.Before > revokedBefore ? current.Before : revokedBefore,
            current.RetainUntil > retainUntil ? current.RetainUntil : retainUntil));
        return Task.CompletedTask;
    }

    public Task<DateTimeOffset?> GetTokensRevokedBeforeAsync(string subject, CancellationToken cancellationToken = default) =>
        Task.FromResult<DateTimeOffset?>(_subjects.TryGetValue(subject, out var entry) && entry.RetainUntil > time.GetUtcNow()
            ? entry.Before
            : null);

    public Task CleanupExpiredAsync(CancellationToken cancellationToken = default)
    {
        foreach (var entry in _subjects.Where(entry => entry.Value.RetainUntil <= time.GetUtcNow()))
        {
            _subjects.TryRemove(entry);
        }

        return Task.CompletedTask;
    }
}
