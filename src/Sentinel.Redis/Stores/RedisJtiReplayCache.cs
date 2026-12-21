using Sentinel.Security.Abstractions.Replay;

namespace Sentinel.Redis.Stores;

/// <summary>
///     Redis-backed implementation of IJtiReplayCache with Fail-Closed semantics.
///     Stores JWT ID (jti) claims to prevent replay attacks.
///     SECURITY INVARIANT: If Redis is unavailable, TryMarkUsedAsync throws an exception.
///     This ensures replay protection never degrades to unsafe fallback behavior.
///     Clients receive 503 Service Unavailable, not a false positive authorization.
/// </summary>
public sealed class RedisJtiReplayCache : ISsfReplayCache
{
    private readonly string _keyPrefix;
    private readonly ILogger<RedisJtiReplayCache> _logger;
    private readonly IRedisConnectionProvider _provider;
    private readonly TimeProvider _timeProvider;

    public RedisJtiReplayCache(
        IRedisConnectionProvider provider,
        RedisOptions options,
        ILogger<RedisJtiReplayCache> logger,
        TimeProvider? timeProvider = null)
    {
        _provider = provider;
        _keyPrefix = options.KeyPrefix;
        _logger = logger;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    ///     Marks a JWT ID as used and prevents any further use.
    ///     ✅ FIX: Safe TTL computation. Protect the clock-skew window with a 1-second minimum TTL to prevent negative TimeSpan
    ///     exceptions.
    /// </summary>
    public async Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jti);

        try
        {
            // Just-in-time asynchronous connection resolution
            var multiplexer = await _provider.GetConnectionAsync(cancellationToken);
            var db = multiplexer.GetDatabase();

            var redisKey = $"{_keyPrefix}jti:{jti}";

            // ✅ FIX: Safe TTL computation. Protect the clock-skew window with a 1-second minimum TTL.
            // If expiresAt is in the past (clock skew), set 1 second TTL instead of crashing on negative TimeSpan.
            var timeToLive = expiresAt - _timeProvider.GetUtcNow();
            if (timeToLive <= TimeSpan.Zero)
            {
                timeToLive = TimeSpan.FromSeconds(1);
            }

            // SET key value NX EX timeout: Set if not exists, with expiration
            var result = await db.StringSetAsync(redisKey, "1", timeToLive, When.NotExists);

            // ✅ FIX: Downgraded from Information to Trace to prevent I/O logging saturation on hot path
            _logger.LogTrace("JTI replay cache operation succeeded.");
            return result;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Redis unavailable and in-memory fallback is disabled (Fail-Closed)");
            throw new ReplayCacheUnavailableException(
                "Redis is unavailable; replay cache check failed. System is Fail-Closed.", ex);
        }
    }

    /// <summary>
    ///     Removes expired JTI entries (garbage collection).
    ///     In Redis, TTL expiration happens automatically, so this is a no-op.
    /// </summary>
    public async Task CleanupExpiredAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            // Just-in-time asynchronous connection resolution
            // (verifies connection is available without performing expensive operations)
            _ = await _provider.GetConnectionAsync(cancellationToken);

            // Redis automatically expires keys via TTL
            _logger.LogDebug("JTI cleanup (no-op in Redis, TTL-based expiration)");
            await Task.CompletedTask;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Redis unavailable during cleanup (Fail-Closed)");
            throw new ReplayCacheUnavailableException("Redis is unavailable for cleanup. System is Fail-Closed.", ex);
        }
    }

    private const string DeliveryScript = """
        local key = KEYS[1]
        local t = redis.call('TIME')
        local now = tonumber(t[1])
        if ARGV[1] == 'begin' then
            if tonumber(ARGV[4]) <= now then return -1 end
            if redis.call('EXISTS', key) == 0 then
                redis.call('HSET', key, 'digest', ARGV[3], 'next', 0)
                redis.call('EXPIREAT', key, ARGV[4])
            elseif redis.call('TYPE', key).ok ~= 'hash' or redis.call('HGET', key, 'digest') ~= ARGV[3] then
                return -1
            end
            if redis.call('HGET', key, 'next') == '-1' then return -3 end
            if tonumber(redis.call('HGET', key, 'until') or '0') > now then return -2 end
        else
            if redis.call('HGET', key, 'owner') ~= ARGV[2] or
               tonumber(redis.call('HGET', key, 'until') or '0') <= now then return -2 end
            redis.call('HSET', key, 'next', ARGV[3])
            if ARGV[4] == '1' then
                redis.call('HDEL', key, 'until', 'owner')
                return 0
            end
        end
        redis.call('HSET', key, 'owner', ARGV[2], 'until', now + 60)
        return tonumber(redis.call('HGET', key, 'next'))
        """;

    public async Task<int?> BeginAsync(string key, string digest, string owner, DateTimeOffset expiry, CancellationToken ct)
    {
        var db = (await _provider.GetConnectionAsync(ct)).GetDatabase();
        var cursor = (int)await db.ScriptEvaluateAsync(DeliveryScript, [$"{_keyPrefix}jti:{key}"],
            ["begin", owner, digest, expiry.ToUnixTimeSeconds()]).WaitAsync(ct);
        return cursor switch
        {
            -2 => throw new InvalidOperationException("SET delivery is in progress."),
            -3 => ISsfReplayCache.Completed,
            -1 => null,
            _ => cursor
        };
    }

    public async Task CheckpointAsync(string key, string owner, int next, bool release, bool completed, CancellationToken ct)
    {
        var db = (await _provider.GetConnectionAsync(ct)).GetDatabase();
        var result = (int)await db.ScriptEvaluateAsync(DeliveryScript, [$"{_keyPrefix}jti:{key}"],
            ["checkpoint", owner, completed ? -1 : next, release || completed ? 1 : 0]).WaitAsync(ct);
        if (result < 0) throw new InvalidOperationException("SET delivery lease lost.");
    }
}
