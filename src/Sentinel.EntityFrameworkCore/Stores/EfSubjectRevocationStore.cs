using System.Security.Cryptography;
using System.Text;
using Sentinel.EntityFrameworkCore.Models;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.EntityFrameworkCore.Stores;

/// <summary>
///     Entity Framework Core implementation of <see cref="ISubjectRevocationStore" />.
///     Fail-closed: every database failure surfaces as <see cref="SessionBlacklistUnavailableException" />.
/// </summary>
internal sealed class EfSubjectRevocationStore : ISubjectRevocationStore
{
    private const int MaxAttempts = 3;

    private readonly IDbContextFactory<SentinelSecurityDbContext> _contextFactory;
    private readonly ILogger<EfSubjectRevocationStore> _logger;
    private readonly TimeProvider _timeProvider;

    public EfSubjectRevocationStore(
        IDbContextFactory<SentinelSecurityDbContext> contextFactory,
        ILogger<EfSubjectRevocationStore> logger,
        TimeProvider? timeProvider = null)
    {
        _contextFactory = contextFactory ?? throw new ArgumentNullException(nameof(contextFactory));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task RevokeTokensIssuedBeforeAsync(string subject, DateTimeOffset revokedBefore,
        DateTimeOffset retainUntil, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);

        if (retainUntil <= _timeProvider.GetUtcNow())
        {
            return; // Every token issued before the revocation has already expired.
        }

        var id = Hash(subject);
        Exception? lastError = null;

        // Insert, or raise an existing row to the later instant. A concurrent insert of the same subject
        // surfaces as a DbUpdateException on one side; that side re-reads and updates on the next attempt.
        for (var attempt = 0; attempt < MaxAttempts; attempt++)
        {
            try
            {
                await using var context = await _contextFactory.CreateDbContextAsync(cancellationToken)
                    .ConfigureAwait(false);
                var existing = await context.SubjectRevocations
                    .FirstOrDefaultAsync(e => e.SubjectHash == id, cancellationToken).ConfigureAwait(false);

                if (existing is null)
                {
                    context.SubjectRevocations.Add(new SubjectRevocationEntry
                    {
                        SubjectHash = id,
                        RevokedBefore = revokedBefore,
                        ExpiresAt = retainUntil
                    });
                }
                else
                {
                    if (existing.RevokedBefore < revokedBefore)
                    {
                        existing.RevokedBefore = revokedBefore;
                    }

                    if (existing.ExpiresAt < retainUntil)
                    {
                        existing.ExpiresAt = retainUntil;
                    }
                }

                await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (DbUpdateException ex)
            {
                lastError = ex;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lastError = ex;
                break;
            }
        }

        _logger.LogError(lastError, "Database unavailable while revoking subject tokens (Fail-Closed)");
        throw new SessionBlacklistUnavailableException(
            "Database is unavailable; subject revocation is Fail-Closed.", lastError);
    }

    public async Task<DateTimeOffset?> GetTokensRevokedBeforeAsync(string subject,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);

        try
        {
            var id = Hash(subject);
            var now = _timeProvider.GetUtcNow();
            await using var context = await _contextFactory.CreateDbContextAsync(cancellationToken)
                .ConfigureAwait(false);
            var entry = await context.SubjectRevocations.AsNoTracking()
                .FirstOrDefaultAsync(e => e.SubjectHash == id && e.ExpiresAt > now, cancellationToken)
                .ConfigureAwait(false);
            return entry?.RevokedBefore;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Database unavailable for subject revocation check (Fail-Closed)");
            throw new SessionBlacklistUnavailableException(
                "Database is unavailable for subject revocation check.", ex);
        }
    }

    public async Task CleanupExpiredAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var now = _timeProvider.GetUtcNow();
            await using var context = await _contextFactory.CreateDbContextAsync(cancellationToken)
                .ConfigureAwait(false);
            var removed = await context.SubjectRevocations
                .Where(e => e.ExpiresAt <= now)
                .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            _logger.LogInformation("Cleaned up {Count} expired subject revocation entries", removed);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Database unavailable for subject revocation cleanup");
            throw new SessionBlacklistUnavailableException("Database is unavailable for cleanup.", ex);
        }
    }

    private static string Hash(string subject) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(subject)));
}
