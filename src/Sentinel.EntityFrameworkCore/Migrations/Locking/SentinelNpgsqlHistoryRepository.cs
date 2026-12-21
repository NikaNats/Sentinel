// NpgsqlHistoryRepository is a provider-internal API; the provider version is pinned by the central package lock.
#pragma warning disable EF1001

using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Storage;
using Npgsql;
using Npgsql.EntityFrameworkCore.PostgreSQL.Migrations.Internal;

namespace Sentinel.EntityFrameworkCore.Migrations.Locking;

/// <summary>
///     History repository that holds a session-level PostgreSQL advisory lock for the whole migration run.
/// </summary>
/// <remarks>
///     The stock Npgsql repository takes <c>LOCK TABLE "__EFMigrationsHistory"</c> inside the migration
///     transaction. EF Core commits after every migration and only re-takes the lock for the next one,
///     without re-reading the history table, so two instances migrating concurrently across more than one
///     pending migration can both apply the same migration (<c>42P07 relation already exists</c>).
///     A session-level advisory lock is held from the history read until every pending migration is
///     committed, so a concurrent instance only reads the history once the first one is finished.
/// </remarks>
public sealed class SentinelNpgsqlHistoryRepository(HistoryRepositoryDependencies dependencies)
    : NpgsqlHistoryRepository(dependencies)
{
    /// <summary>
    ///     Advisory lock key shared by every Sentinel instance migrating the security cache schema.
    /// </summary>
    internal const long MigrationLockKey = 0x53_45_4E_54_4D_49_47_52; // "SENTMIGR"

    /// <inheritdoc />
    public override LockReleaseBehavior LockReleaseBehavior => LockReleaseBehavior.Connection;

    /// <inheritdoc />
    public override IMigrationsDatabaseLock AcquireDatabaseLock()
    {
        Dependencies.MigrationsLogger.AcquiringMigrationLock();
        Dependencies.RawSqlCommandBuilder
            .Build(FormattableString.Invariant($"SELECT pg_advisory_lock({MigrationLockKey})"))
            .ExecuteNonQuery(CreateCommandParameters());
        return new AdvisoryLock(this);
    }

    /// <inheritdoc />
    public override async Task<IMigrationsDatabaseLock> AcquireDatabaseLockAsync(CancellationToken cancellationToken = default)
    {
        Dependencies.MigrationsLogger.AcquiringMigrationLock();
        await Dependencies.RawSqlCommandBuilder
            .Build(FormattableString.Invariant($"SELECT pg_advisory_lock({MigrationLockKey})"))
            .ExecuteNonQueryAsync(CreateCommandParameters(), cancellationToken)
            .ConfigureAwait(false);
        return new AdvisoryLock(this);
    }

    private RelationalCommandParameterObject CreateCommandParameters() =>
        new(
            Dependencies.Connection,
            null,
            null,
            Dependencies.CurrentContext.Context,
            Dependencies.CommandLogger,
            CommandSource.Migrations);

    private void ReleaseLock()
    {
        try
        {
            Dependencies.RawSqlCommandBuilder
                .Build(FormattableString.Invariant($"SELECT pg_advisory_unlock({MigrationLockKey})"))
                .ExecuteNonQuery(CreateCommandParameters());
        }
        catch (Exception ex) when (ex is DbException or InvalidOperationException)
        {
            // The unlock can fail when the migration transaction was aborted or the connection broke.
            // A pooled physical connection would keep the lock, so make sure it is not reused.
            DiscardPhysicalConnection();
        }
    }

    private async ValueTask ReleaseLockAsync()
    {
        try
        {
            await Dependencies.RawSqlCommandBuilder
                .Build(FormattableString.Invariant($"SELECT pg_advisory_unlock({MigrationLockKey})"))
                .ExecuteNonQueryAsync(CreateCommandParameters())
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is DbException or InvalidOperationException)
        {
            DiscardPhysicalConnection();
        }
    }

    private void DiscardPhysicalConnection()
    {
        if (Dependencies.Connection.DbConnection is NpgsqlConnection npgsqlConnection)
        {
            NpgsqlConnection.ClearPool(npgsqlConnection);
        }
    }

    private sealed class AdvisoryLock(SentinelNpgsqlHistoryRepository repository) : IMigrationsDatabaseLock
    {
        private int _released;

        IHistoryRepository IMigrationsDatabaseLock.HistoryRepository => repository;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                repository.ReleaseLock();
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                await repository.ReleaseLockAsync().ConfigureAwait(false);
            }
        }
    }
}
#pragma warning restore EF1001
