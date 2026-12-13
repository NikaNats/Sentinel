using Microsoft.EntityFrameworkCore;
using Sentinel.Security.Abstractions.Idempotency;

namespace Sentinel.EntityFrameworkCore.Stores;

/// <summary>Commits a PostgreSQL business write and its replayable result together.</summary>
public static class PostgresIdempotentOperation
{
    /// <summary>Apply once in a migration. Retain records for the business deduplication horizon.</summary>
    public const string Schema = """
        CREATE TABLE sentinel_operation (
            operation_key text PRIMARY KEY,
            fingerprint text NOT NULL,
            result bytea
        )
        """;

    /// <summary>
    /// Supply a fresh context per attempt, an authenticated, scoped lease and only transactional
    /// database work on this context. External effects require an outbox.
    /// Returns null if another request used this key with a different fingerprint.
    /// </summary>
    public static async Task<byte[]?> ExecuteAsync<TContext>(TContext db, IdempotencyLease lease,
        Func<TContext, CancellationToken, Task<byte[]>> execute, CancellationToken ct = default)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(execute);
        if (db.ChangeTracker.HasChanges()) throw new InvalidOperationException("Expected a fresh context.");
        await using var tx = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct);
        var inserted = await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO sentinel_operation (operation_key, fingerprint)
            VALUES ({lease.Key}, {lease.Fingerprint}) ON CONFLICT (operation_key) DO NOTHING
            """, ct);

        if (inserted == 0)
        {
            return await db.Database.SqlQuery<byte[]>($"""
                SELECT result AS "Value" FROM sentinel_operation
                WHERE operation_key = {lease.Key} AND fingerprint = {lease.Fingerprint}
                """).SingleOrDefaultAsync(ct);
        }

        var result = await execute(db, ct) ?? throw new InvalidOperationException("Operation result is required.");
        await db.SaveChangesAsync(ct);
        var saved = await db.Database.ExecuteSqlInterpolatedAsync($"""
            UPDATE sentinel_operation SET result = {result} WHERE operation_key = {lease.Key}
            """, ct);
        if (saved != 1) throw new InvalidOperationException("Operation record was lost.");
        await tx.CommitAsync(ct);
        return result;
    }
}
