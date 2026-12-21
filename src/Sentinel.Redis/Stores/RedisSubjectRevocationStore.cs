using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Redis.Stores;

/// <summary>
///     Redis-backed <see cref="ISubjectRevocationStore" />. Fail-closed: any Redis failure surfaces as
///     <see cref="SessionBlacklistUnavailableException" />.
/// </summary>
public sealed class RedisSubjectRevocationStore : ISubjectRevocationStore
{
    // Keeps the larger of the stored and the new instant, and never shortens the retention.
    private const string RevokeScript = """
        local current = redis.call('GET', KEYS[1])
        if (not current) or tonumber(current) < tonumber(ARGV[1]) then
            redis.call('SET', KEYS[1], ARGV[1])
        end
        local ttl = redis.call('PTTL', KEYS[1])
        if ttl < tonumber(ARGV[2]) then
            redis.call('PEXPIRE', KEYS[1], ARGV[2])
        end
        return 1
        """;

    private readonly string _keyPrefix;
    private readonly ILogger<RedisSubjectRevocationStore> _logger;
    private readonly IRedisConnectionProvider _provider;
    private readonly TimeProvider _timeProvider;

    public RedisSubjectRevocationStore(
        IRedisConnectionProvider provider,
        RedisOptions options,
        ILogger<RedisSubjectRevocationStore> logger,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _provider = provider ?? throw new ArgumentNullException(nameof(provider));
        _keyPrefix = options.KeyPrefix;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task RevokeTokensIssuedBeforeAsync(string subject, DateTimeOffset revokedBefore,
        DateTimeOffset retainUntil, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);

        var ttl = retainUntil - _timeProvider.GetUtcNow();
        if (ttl <= TimeSpan.Zero)
        {
            return; // Every token issued before the revocation has already expired.
        }

        try
        {
            var db = (await _provider.GetConnectionAsync(cancellationToken).ConfigureAwait(false)).GetDatabase();
            await db.ScriptEvaluateAsync(RevokeScript, [Key(subject)],
            [
                revokedBefore.ToUnixTimeMilliseconds(),
                Math.Max(1L, (long)Math.Ceiling(ttl.TotalMilliseconds))
            ]).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Redis unavailable while revoking subject tokens (Fail-Closed)");
            throw new SessionBlacklistUnavailableException(
                "Redis is unavailable; subject revocation is Fail-Closed.", ex);
        }
    }

    public async Task<DateTimeOffset?> GetTokensRevokedBeforeAsync(string subject,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);

        RedisValue value;
        try
        {
            var db = (await _provider.GetConnectionAsync(cancellationToken).ConfigureAwait(false)).GetDatabase();
            value = await db.StringGetAsync(Key(subject)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Redis unavailable for subject revocation check (Fail-Closed)");
            throw new SessionBlacklistUnavailableException(
                "Redis is unavailable for subject revocation check. System is Fail-Closed.", ex);
        }

        if (value.IsNullOrEmpty)
        {
            return null;
        }

        // A value that cannot be read must not silently turn into "not revoked".
        return long.TryParse(value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var ms)
            ? DateTimeOffset.FromUnixTimeMilliseconds(ms)
            : throw new SessionBlacklistUnavailableException("Subject revocation record is corrupt.");
    }

    public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

    private RedisKey Key(string subject) =>
        $"{_keyPrefix}subject-revoked:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(subject)))}";
}
