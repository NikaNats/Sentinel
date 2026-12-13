using Microsoft.EntityFrameworkCore;
using Sentinel.EntityFrameworkCore.Stores;
using Sentinel.Security.Abstractions.Idempotency;
using Testcontainers.PostgreSql;

namespace Sentinel.Tests.Integration.Integration;

public sealed class TransactionalOperationTests
{
    [Fact]
    public async Task RollbackThenConcurrentRetriesCommitOneBusinessWrite()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var postgres = new PostgreSqlBuilder("postgres:16-alpine").Build();
        await postgres.StartAsync(ct);
        var options = new DbContextOptionsBuilder().UseNpgsql(postgres.GetConnectionString()).Options;
        await using var setup = new DbContext(options);
        await setup.Database.ExecuteSqlRawAsync(PostgresIdempotentOperation.Schema, ct);
        await setup.Database.ExecuteSqlRawAsync("CREATE TABLE transfers (amount int)", ct);

        async Task<byte[]?> Run(string fingerprint, bool fail = false)
        {
            await using var db = new DbContext(options);
            return await PostgresIdempotentOperation.ExecuteAsync(db, new IdempotencyLease("user:key", fingerprint),
                async (context, token) =>
                {
                    await context.Database.ExecuteSqlRawAsync("INSERT INTO transfers VALUES (10)", token);
                    if (fail) throw new InvalidOperationException("Interrupted");
                    return new byte[] { 42 };
                }, ct);
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() => Run("same", true));
        var results = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Run("same")));
        Assert.All(results, bytes => Assert.Equal(new byte[] { 42 }, bytes));
        Assert.Null(await Run("changed"));
        Assert.Equal(1, await setup.Database.SqlQueryRaw<int>("SELECT amount FROM transfers").CountAsync(ct));
    }
}
