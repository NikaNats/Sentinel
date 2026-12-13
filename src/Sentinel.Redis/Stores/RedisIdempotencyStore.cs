using System.Text.Json;
using Sentinel.Security.Abstractions.Idempotency;
using Sentinel.Security.Diagnostics;

namespace Sentinel.Redis.Stores;

public sealed class RedisIdempotencyStore(
    IRedisConnectionProvider provider,
    ILogger<RedisIdempotencyStore> logger) : IIdempotencyStore
{
    private const string CompleteScript = """
        if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
        redis.call('PSETEX', KEYS[1], ARGV[2], ARGV[3])
        return 1
        """;

    private const string ReleaseScript = """
        if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
        return redis.call('DEL', KEYS[1])
        """;

    private static string LockValue(IdempotencyLease lease) => $"IN_PROGRESS:{lease.Fingerprint}:{lease.Owner:N}";

    private const int MaxAcquisitionAttempts = 3;

    public async Task<(IdempotencyAcquireResult State, CachedHttpResponse? Response)> TryAcquireAsync(
        IdempotencyLease lease,
        TimeSpan inProgressTtl,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        var key = lease.Key;
        try
        {
            var multiplexer = await provider.GetConnectionAsync(cancellationToken);
            var db = multiplexer.GetDatabase();

            for (var attempt = 1; attempt <= MaxAcquisitionAttempts; attempt++)
            {
                var acquired =
                    await db.StringSetAsync(key, LockValue(lease), inProgressTtl, When.NotExists, CommandFlags.None);
                if (acquired)
                {
                    return (IdempotencyAcquireResult.Acquired, null);
                }

                // Emit SRE/SIEM OpenTelemetry signal for lock contention (another pod holds IN_PROGRESS).
                AuthTelemetry.IdempotencyLockContentions.Add(1);

                var state = await db.StringGetAsync(key);
                if (state.IsNullOrEmpty)
                {
                    logger.LogWarning(
                        "Idempotency lock race detected for key {Key}. Retrying acquisition. Attempt {Attempt}/{Max}",
                        key, attempt, MaxAcquisitionAttempts);
                    continue;
                }

                var value = state.ToString();
                if (value.StartsWith($"IN_PROGRESS:{lease.Fingerprint}:", StringComparison.Ordinal))
                {
                    return (IdempotencyAcquireResult.InProgress, null);
                }

                var prefix = $"COMPLETED:{lease.Fingerprint}:";
                if (!value.StartsWith(prefix, StringComparison.Ordinal))
                {
                    return (IdempotencyAcquireResult.Mismatch, null);
                }

                var cached = JsonSerializer.Deserialize(value.AsSpan(prefix.Length),
                    RedisJsonContext.Default.CachedHttpResponse);
                return (IdempotencyAcquireResult.Completed, cached ??
                    throw new IdempotencyStoreUnavailableException("Invalid cached idempotency result."));
            }

            logger.LogCritical(
                "Idempotency lock acquisition exhausted all attempts due to extreme concurrency for key {Key}.", key);
            return (IdempotencyAcquireResult.InProgress, null);
        }
        catch (IdempotencyStoreUnavailableException)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Redis unavailable during idempotency acquire for key {Key}.", key);
            throw new IdempotencyStoreUnavailableException("Redis is unavailable.", ex);
        }
    }

    public async Task MarkCompletedAsync(IdempotencyLease lease, CachedHttpResponse response, TimeSpan completedTtl,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        var key = lease.Key;
        try
        {
            var multiplexer = await provider.GetConnectionAsync(cancellationToken);
            var db = multiplexer.GetDatabase();

            var json = JsonSerializer.Serialize(response, RedisJsonContext.Default.CachedHttpResponse);

            var result = await db.ScriptEvaluateAsync(CompleteScript, [key],
                [LockValue(lease), checked((long)completedTtl.TotalMilliseconds), $"COMPLETED:{lease.Fingerprint}:{json}"]);
            if ((long)result != 1)
            {
                throw new IdempotencyStoreUnavailableException("Idempotency lease no longer held.");
            }
        }
        catch (IdempotencyStoreUnavailableException)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Redis unavailable while marking idempotency key {Key} as completed.", key);
            throw new IdempotencyStoreUnavailableException("Redis is unavailable.", ex);
        }
    }

    public async Task ReleaseAsync(IdempotencyLease lease, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        var key = lease.Key;
        try
        {
            var multiplexer = await provider.GetConnectionAsync(cancellationToken);
            var db = multiplexer.GetDatabase();
            await db.ScriptEvaluateAsync(ReleaseScript, [key], [LockValue(lease)]);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Redis unavailable while releasing idempotency key {Key}.", key);
            throw new IdempotencyStoreUnavailableException("Redis is unavailable.", ex);
        }
    }
}
