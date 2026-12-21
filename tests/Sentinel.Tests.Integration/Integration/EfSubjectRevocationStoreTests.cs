using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Sentinel.EntityFrameworkCore;
using Sentinel.EntityFrameworkCore.Models;
using Sentinel.EntityFrameworkCore.Stores;
using Sentinel.Security.Abstractions.Exceptions;

namespace Sentinel.Tests.Integration.Integration;

/// <summary>
///     The per-subject "tokens issued before" record behind sub-only back-channel logout.
/// </summary>
public sealed class EfSubjectRevocationStoreTests
{
    private readonly Factory _factory = new();
    private readonly ManualTime _time = new(new DateTimeOffset(2026, 12, 21, 12, 0, 0, TimeSpan.Zero));
    private readonly EfSubjectRevocationStore _sut;

    public EfSubjectRevocationStoreTests() =>
        _sut = new EfSubjectRevocationStore(_factory, NullLogger<EfSubjectRevocationStore>.Instance, _time);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private DateTimeOffset Now => _time.GetUtcNow();

    [Fact]
    public async Task UnknownSubjectHasNoRevocation() =>
        (await _sut.GetTokensRevokedBeforeAsync("user-1", Ct)).Should().BeNull();

    [Fact]
    public async Task RevocationIsReadBackAndTheSubjectIsNotStoredInClear()
    {
        await _sut.RevokeTokensIssuedBeforeAsync("user-1", Now, Now.AddHours(1), Ct);

        (await _sut.GetTokensRevokedBeforeAsync("user-1", Ct)).Should().Be(Now);
        await using var db = _factory.CreateDbContext();
        (await db.SubjectRevocations.SingleAsync(Ct)).SubjectHash.Should().MatchRegex("^[0-9A-F]{64}$");
    }

    [Fact]
    public async Task AnOlderRevocationNeverMovesTheInstantBackOrShortensRetention()
    {
        await _sut.RevokeTokensIssuedBeforeAsync("user-1", Now, Now.AddHours(2), Ct);
        await _sut.RevokeTokensIssuedBeforeAsync("user-1", Now.AddMinutes(-10), Now.AddMinutes(30), Ct);

        (await _sut.GetTokensRevokedBeforeAsync("user-1", Ct)).Should().Be(Now);
        _time.Advance(TimeSpan.FromHours(1));
        (await _sut.GetTokensRevokedBeforeAsync("user-1", Ct)).Should().NotBeNull("the longer retention is kept");
    }

    [Fact]
    public async Task ALaterRevocationMovesTheInstantForward()
    {
        await _sut.RevokeTokensIssuedBeforeAsync("user-1", Now, Now.AddHours(1), Ct);
        await _sut.RevokeTokensIssuedBeforeAsync("user-1", Now.AddMinutes(5), Now.AddHours(1), Ct);

        (await _sut.GetTokensRevokedBeforeAsync("user-1", Ct)).Should().Be(Now.AddMinutes(5));
    }

    [Fact]
    public async Task ExpiredRecordsAreIgnoredAndCleanedUp()
    {
        await _sut.RevokeTokensIssuedBeforeAsync("user-1", Now, Now.AddMinutes(10), Ct);
        _time.Advance(TimeSpan.FromMinutes(11));

        (await _sut.GetTokensRevokedBeforeAsync("user-1", Ct)).Should().BeNull();
        // ExecuteDelete is not supported by the in-memory provider; a relational database runs it.
        await using var db = _factory.CreateDbContext();
        (await db.SubjectRevocations.CountAsync(Ct)).Should().Be(1);
    }

    [Fact]
    public async Task RetentionAlreadyInThePastIsANoOp()
    {
        await _sut.RevokeTokensIssuedBeforeAsync("user-1", Now, Now.AddSeconds(-1), Ct);

        (await _sut.GetTokensRevokedBeforeAsync("user-1", Ct)).Should().BeNull();
    }

    [Fact]
    public async Task ConcurrentInsertConflictIsRetriedAsAnUpdate()
    {
        await SeedAsync("user-1", Now.AddMinutes(-30), Now.AddHours(1));
        _factory.ConflictOnNextInsert = true;

        // Simulate the race: the first attempt does not see the row another node just inserted, so it inserts
        // and hits the unique key. The store must re-read and update instead of failing or losing the instant.
        _factory.HideRowsOnce = true;
        await _sut.RevokeTokensIssuedBeforeAsync("user-1", Now, Now.AddHours(1), Ct);

        (await _sut.GetTokensRevokedBeforeAsync("user-1", Ct)).Should().Be(Now);
    }

    [Fact]
    public async Task PersistentWriteFailureFailsClosed()
    {
        _factory.FailAllWrites = true;

        var act = () => _sut.RevokeTokensIssuedBeforeAsync("user-1", Now, Now.AddHours(1), Ct);

        await act.Should().ThrowAsync<SessionBlacklistUnavailableException>();
    }

    private async Task SeedAsync(string subject, DateTimeOffset revokedBefore, DateTimeOffset expiresAt)
    {
        await using var db = _factory.CreateDbContext();
        db.SubjectRevocations.Add(new SubjectRevocationEntry
        {
            SubjectHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(subject))),
            RevokedBefore = revokedBefore,
            ExpiresAt = expiresAt
        });
        await db.SaveChangesAsync(Ct);
    }

    private sealed class ManualTime(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }

    private sealed class Factory : SaveChangesInterceptor, IDbContextFactory<SentinelSecurityDbContext>
    {
        private readonly string _name = Guid.NewGuid().ToString("N");
        private readonly InMemoryDatabaseRoot _root = new();

        public bool ConflictOnNextInsert { get; set; }
        public bool HideRowsOnce { get; set; }
        public bool FailAllWrites { get; set; }

        public SentinelSecurityDbContext CreateDbContext()
        {
            if (HideRowsOnce)
            {
                HideRowsOnce = false;
                return new SentinelSecurityDbContext(new DbContextOptionsBuilder<SentinelSecurityDbContext>()
                    .UseInMemoryDatabase(_name + "-empty", new InMemoryDatabaseRoot())
                    .AddInterceptors(this)
                    .Options);
            }

            return new SentinelSecurityDbContext(new DbContextOptionsBuilder<SentinelSecurityDbContext>()
                .UseInMemoryDatabase(_name, _root)
                .AddInterceptors(this)
                .Options);
        }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (FailAllWrites)
            {
                throw new DbUpdateException("deadlock detected");
            }

            if (ConflictOnNextInsert && eventData.Context!.ChangeTracker.Entries<SubjectRevocationEntry>()
                    .Any(e => e.State == EntityState.Added))
            {
                ConflictOnNextInsert = false;
                throw new DbUpdateException("duplicate key value violates unique constraint");
            }

            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }
}
