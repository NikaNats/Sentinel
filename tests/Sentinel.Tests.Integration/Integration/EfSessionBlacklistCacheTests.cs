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
///     A failed insert must never be reported as a successful revocation. The insert failure is simulated with
///     an interceptor, so these tests need no database container.
/// </summary>
public sealed class EfSessionBlacklistCacheTests
{
    private readonly Factory _factory = new();
    private readonly EfSessionBlacklistCache _sut;

    public EfSessionBlacklistCacheTests() =>
        _sut = new EfSessionBlacklistCache(_factory, NullLogger<EfSessionBlacklistCache>.Instance);

    [Fact]
    public async Task InsertFailureWithoutExistingRow_FailsClosed()
    {
        _factory.FailInserts = true;
        var ct = TestContext.Current.CancellationToken;

        var act = () => _sut.BlacklistSessionAsync("sid-1", DateTimeOffset.UtcNow.AddHours(1), ct);

        await act.Should().ThrowAsync<SessionBlacklistUnavailableException>();
        _factory.FailInserts = false;
        (await _sut.IsBlacklistedAsync("sid-1", ct)).Should().BeFalse();
    }

    [Fact]
    public async Task InsertFailureOverExpiredRow_ExtendsItSoTheSessionIsRevoked()
    {
        var ct = TestContext.Current.CancellationToken;
        await SeedAsync("sid-2", DateTimeOffset.UtcNow.AddMinutes(-5), ct);
        (await _sut.IsBlacklistedAsync("sid-2", ct)).Should().BeFalse("the old entry has expired");

        _factory.FailInserts = true;
        var expiresAt = DateTimeOffset.UtcNow.AddHours(1);
        await _sut.BlacklistSessionAsync("sid-2", expiresAt, ct);

        (await _sut.IsBlacklistedAsync("sid-2", ct)).Should().BeTrue();
        (await ReadExpiryAsync("sid-2", ct)).Should().Be(expiresAt);
    }

    [Fact]
    public async Task InsertFailureOverLongerLivedRow_KeepsTheLongerExpiry()
    {
        var ct = TestContext.Current.CancellationToken;
        var existing = DateTimeOffset.UtcNow.AddHours(8);
        await SeedAsync("sid-3", existing, ct);

        _factory.FailInserts = true;
        await _sut.BlacklistSessionAsync("sid-3", DateTimeOffset.UtcNow.AddHours(1), ct);

        (await ReadExpiryAsync("sid-3", ct)).Should().Be(existing);
        (await _sut.IsBlacklistedAsync("sid-3", ct)).Should().BeTrue();
    }

    private async Task SeedAsync(string sessionId, DateTimeOffset expiresAt, CancellationToken ct)
    {
        await using var context = _factory.CreateDbContext();
        context.SessionBlacklist.Add(new SessionBlacklistEntry { SessionId = sessionId, ExpiresAt = expiresAt });
        await context.SaveChangesAsync(ct);
    }

    private async Task<DateTimeOffset> ReadExpiryAsync(string sessionId, CancellationToken ct)
    {
        await using var context = _factory.CreateDbContext();
        return (await context.SessionBlacklist.AsNoTracking().SingleAsync(e => e.SessionId == sessionId, ct))
            .ExpiresAt;
    }

    /// <summary>Shares one in-memory database and fails inserts of blacklist rows on demand.</summary>
    private sealed class Factory : SaveChangesInterceptor, IDbContextFactory<SentinelSecurityDbContext>
    {
        private readonly string _name = Guid.NewGuid().ToString("N");
        private readonly InMemoryDatabaseRoot _root = new();

        public bool FailInserts { get; set; }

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
            if (FailInserts && eventData.Context!.ChangeTracker.Entries<SessionBlacklistEntry>()
                    .Any(e => e.State == EntityState.Added))
            {
                throw new DbUpdateException("Simulated write failure.");
            }

            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }
}
