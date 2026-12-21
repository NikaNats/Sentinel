using Sentinel.EntityFrameworkCore.Models;
using Sentinel.Security.Abstractions.Replay;

namespace Sentinel.EntityFrameworkCore.Stores;

/// <summary>
///     Entity Framework Core implementation of IJtiReplayCache.
///     Stores JWT IDs in a relational database to prevent token replay attacks.
/// </summary>
internal sealed class EfJtiReplayCache : IJtiReplayCache
{
    private readonly IDbContextFactory<SentinelSecurityDbContext> _contextFactory;
    private readonly ILogger<EfJtiReplayCache> _logger;

    public EfJtiReplayCache(
        IDbContextFactory<SentinelSecurityDbContext> contextFactory,
        ILogger<EfJtiReplayCache> logger)
    {
        _contextFactory = contextFactory ?? throw new ArgumentNullException(nameof(contextFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    ///     Marks a JWT ID as used and prevents any further use.
    /// </summary>
    public async Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jti);

        try
        {
            await using var context = _contextFactory.CreateDbContext();

            var entry = new JtiReplayCacheEntry
            {
                Jti = jti,
                ExpiresAt = expiresAt
            };

            context.JtiReplayCache.Add(entry);
            await context.SaveChangesAsync(cancellationToken);

            _logger.LogInformation("JTI marked as used");
            return true;
        }
        catch (DbUpdateException)
        {
            // Provider-agnostic UNIQUE constraint violation detection.
            // The JTI column has a unique constraint; if we reach here, it's a replay attempt.
            _logger.LogWarning("JTI replay detected");
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Database unavailable for JTI replay cache");
            throw new ReplayCacheUnavailableException("Database is unavailable for JTI replay cache.", ex);
        }
    }

    /// <summary>
    ///     Removes a reservation so a failed operation guarded by it can be retried.
    /// </summary>
    public async Task<bool> TryReleaseAsync(string jti, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(jti);

        try
        {
            await using var context = _contextFactory.CreateDbContext();
            var removed = await context.JtiReplayCache
                .Where(e => e.Jti == jti)
                .ExecuteDeleteAsync(cancellationToken);
            return removed > 0;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Database unavailable while releasing JTI reservation");
            return false;
        }
    }

    /// <summary>
    ///     Removes expired JTI entries from the database (garbage collection).
    /// </summary>
    public async Task CleanupExpiredAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await using var context = _contextFactory.CreateDbContext();

            var expiredCount = await context.JtiReplayCache
                .Where(e => e.ExpiresAt <= DateTimeOffset.UtcNow)
                .ExecuteDeleteAsync(cancellationToken);

            _logger.LogInformation("Cleaned up {Count} expired JTI entries", expiredCount);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Database unavailable for JTI cleanup");
            throw new ReplayCacheUnavailableException("Database is unavailable for cleanup.", ex);
        }
    }
}
