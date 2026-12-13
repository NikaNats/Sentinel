using System.Security.Cryptography;
using System.Text;
using StackExchange.Redis;

namespace Sentinel.Redis;

/// <summary>Shares a rolling request window across replicas using the primary's clock.</summary>
public sealed class RedisRequestQuota(IRedisConnectionProvider provider, RedisOptions options)
{
    private const string Acquire = """
        local t = redis.call('TIME')
        local now = t[1] * 1000 + math.floor(t[2] / 1000)
        redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - ARGV[1])
        if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
        redis.call('ZADD', KEYS[1], now, ARGV[3])
        redis.call('PEXPIRE', KEYS[1], ARGV[1])
        return 1
        """;

    public async Task<bool> TryAcquireAsync(string partition, int limit, int seconds, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(seconds);
        var db = (await provider.GetConnectionAsync(ct)).GetDatabase();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(partition)));
        var result = await db.ScriptEvaluateAsync(Acquire, [options.KeyPrefix + "quota:" + hash],
            [seconds * 1000L, limit, Guid.NewGuid().ToString("N")]).WaitAsync(ct);
        return (int)result == 1;
    }

    /// <summary>Verify write access, including after primary promotion.</summary>
    public async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        var db = (await provider.GetConnectionAsync(ct)).GetDatabase();
        return await db.StringSetAsync(options.KeyPrefix + "probe:ready", "1", TimeSpan.FromSeconds(15),
            flags: CommandFlags.DemandMaster).WaitAsync(ct);
    }
}
