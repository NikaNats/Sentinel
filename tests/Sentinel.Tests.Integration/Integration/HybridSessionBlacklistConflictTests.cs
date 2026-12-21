using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Sentinel.EntityFrameworkCore;
using Sentinel.EntityFrameworkCore.Models;
using Sentinel.EntityFrameworkCore.Stores;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Tests.Integration.Integration;

/// <summary>
///     When the revocation insert hits the unique key, the existing row must be confirmed and extended.
///     Failing to do so must surface as a failed revocation, never as success.
/// </summary>
public sealed class HybridSessionBlacklistConflictTests : IDisposable
{
    private readonly Factory _factory = new();
    private readonly Mock<ISessionBlacklistCache> _redis = new();
    private readonly HybridSessionBlacklistCache _sut;

    public HybridSessionBlacklistConflictTests() =>
        _sut = new HybridSessionBlacklistCache(_redis.Object, NullLogger<HybridSessionBlacklistCache>.Instance,
            _factory, TimeProvider.System);

    public void Dispose() => _sut.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string Hash(string sessionId) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionId)));

    [Fact]
    public async Task ConflictWithAnExpiredRowExtendsItSoTheSessionIsRevoked()
    {
        await SeedAsync("sid-1", DateTimeOffset.UtcNow.AddMinutes(-5));
        _factory.ConflictOnInsert = true;

        await _sut.BlacklistSessionAsync("sid-1", DateTimeOffset.UtcNow.AddHours(1), Ct);

        _factory.ConflictOnInsert = false;
        (await _sut.IsBlacklistedAsync("sid-1", Ct)).Should().BeTrue();
    }

    [Fact]
    public async Task ConflictWhoseRowWasDeletedMeanwhileIsReportedAsAFailedRevocation()
    {
        _factory.ConflictOnInsert = true;

        var act = () => _sut.BlacklistSessionAsync("sid-2", DateTimeOffset.UtcNow.AddHours(1), Ct);

        await act.Should().ThrowAsync<SessionBlacklistUnavailableException>();
        _redis.Verify(x => x.BlacklistSessionAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(),
            It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task ConflictWhoseExtensionCannotBeSavedIsReportedAsAFailedRevocation()
    {
        await SeedAsync("sid-3", DateTimeOffset.UtcNow.AddMinutes(-5));
        _factory.ConflictOnInsert = true;
        _factory.FailUpdates = true;

        var act = () => _sut.BlacklistSessionAsync("sid-3", DateTimeOffset.UtcNow.AddHours(1), Ct);

        await act.Should().ThrowAsync<SessionBlacklistUnavailableException>();
    }

    [Fact]
    public async Task ConflictWithALongerLivedRowKeepsItAndSucceeds()
    {
        var existing = DateTimeOffset.UtcNow.AddHours(8);
        await SeedAsync("sid-4", existing);
        _factory.ConflictOnInsert = true;
        _factory.FailUpdates = true;

        await _sut.BlacklistSessionAsync("sid-4", DateTimeOffset.UtcNow.AddHours(1), Ct);

        await using var context = _factory.CreateDbContext();
        (await context.SessionBlacklist.AsNoTracking().SingleAsync(e => e.SessionId == Hash("sid-4"), Ct))
            .ExpiresAt.Should().Be(existing);
    }

    private async Task SeedAsync(string sessionId, DateTimeOffset expiresAt)
    {
        await using var context = _factory.CreateDbContext();
        context.SessionBlacklist.Add(new SessionBlacklistEntry
        {
            SessionId = Hash(sessionId),
            ExpiresAt = expiresAt,
            CreatedAt = DateTimeOffset.UtcNow
        });
        await context.SaveChangesAsync(Ct);
    }

    /// <summary>In-memory database that can simulate a unique-key conflict and a failing update.</summary>
    private sealed class Factory : SaveChangesInterceptor, IDbContextFactory<SentinelSecurityDbContext>
    {
        private readonly string _name = Guid.NewGuid().ToString("N");
        private readonly InMemoryDatabaseRoot _root = new();

        public bool ConflictOnInsert { get; set; }
        public bool FailUpdates { get; set; }

        public SentinelSecurityDbContext CreateDbContext() =>
            new(new DbContextOptionsBuilder<SentinelSecurityDbContext>()
                .UseInMemoryDatabase(_name, _root)
                .AddInterceptors(this)
                .Options);

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            var entries = eventData.Context!.ChangeTracker.Entries<SessionBlacklistEntry>().ToList();
            if (ConflictOnInsert && entries.Any(e => e.State == EntityState.Added))
            {
                throw new DbUpdateException("duplicate key", new UniqueViolation());
            }

            if (FailUpdates && entries.Any(e => e.State == EntityState.Modified))
            {
                throw new DbUpdateException("deadlock detected");
            }

            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }

    private sealed class UniqueViolation : DbException
    {
        public UniqueViolation() : base("duplicate key value violates unique constraint")
        {
        }

        public override string SqlState => "23505";
    }
}
