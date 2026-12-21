using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Sentinel.Redis;
using Sentinel.Redis.Extensions;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Token;
using StackExchange.Redis;
using Testcontainers.Redis;

namespace Sentinel.Tests.Integration.Integration;

public sealed class RedisConnectionProviderIntegrationTests : IAsyncLifetime
{
    private readonly RedisContainer _redisContainer = new RedisBuilder("redis:7.4-alpine").Build();
    private string _connectionString = string.Empty;
    private RedisConnectionProvider _sut = null!;

    private static CancellationToken TestCancellationToken => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        await _redisContainer.StartAsync(TestCancellationToken);
        _connectionString = _redisContainer.GetConnectionString();

        var options = new RedisOptions
        {
            EndPoint = _connectionString,
            SyncTimeout = 3000
        };

        _sut = new RedisConnectionProvider(options, NullLogger<RedisConnectionProvider>.Instance);
    }

    public async ValueTask DisposeAsync()
    {
        await _sut.DisposeAsync();
        await _redisContainer.DisposeAsync();
    }

    [Fact]
    public async Task SharedQuotaBoundsConcurrentCallsAcrossConnections()
    {
        var options = new RedisOptions { EndPoint = _connectionString };
        await using var other = new RedisConnectionProvider(options, NullLogger<RedisConnectionProvider>.Instance);
        var a = new RedisRequestQuota(_sut, options);
        var b = new RedisRequestQuota(other, options);
        Assert.True(await b.IsReadyAsync(TestCancellationToken));
        var results = await Task.WhenAll(Enumerable.Range(0, 30).Select(i =>
            (i % 2 == 0 ? a : b).TryAcquireAsync("subject", 5, 10, TestCancellationToken)));
        Assert.Equal(5, results.Count(x => x));
        Assert.True(await b.TryAcquireAsync("other", 5, 10, TestCancellationToken));
    }

    [Fact]
    public async Task DeliveryResumesOnlyForTheSameTokenAndRejectsStaleOwners()
    {
        var cache = new Redis.Stores.RedisJtiReplayCache(_sut, new RedisOptions(),
            NullLogger<Redis.Stores.RedisJtiReplayCache>.Instance);
        var ct = TestCancellationToken;
        var expiry = DateTimeOffset.UtcNow.AddMinutes(5);
        Assert.Equal(0, await cache.BeginAsync("ssf:a", "hash", "A", expiry, ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => cache.BeginAsync("ssf:a", "hash", "B", expiry, ct));
        await cache.CheckpointAsync("ssf:a", "A", 1, true, false, ct);
        Assert.Null(await cache.BeginAsync("ssf:a", "different", "B", expiry, ct));
        Assert.Equal(1, await cache.BeginAsync("ssf:a", "hash", "B", expiry, ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => cache.CheckpointAsync("ssf:a", "A", 2, true, true, ct));
        await cache.CheckpointAsync("ssf:a", "B", 2, true, true, ct);
        Assert.Equal(ISsfReplayCache.Completed, await cache.BeginAsync("ssf:a", "hash", "C", expiry, ct));
        Assert.Null(await cache.BeginAsync("ssf:a", "different", "C", expiry, ct));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RawAndAsyncConsumers_ShareOneConnection(bool rawFirst)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddRedisSecurityCaches(o => o.EndPoint = _connectionString).AddRedisEmailVerificationTokens();
        await using var provider = services.BuildServiceProvider();
        var connectionProvider = provider.GetRequiredService<IRedisConnectionProvider>();
        var first = rawFirst
            ? provider.GetRequiredService<IConnectionMultiplexer>()
            : await connectionProvider.GetConnectionAsync(TestCancellationToken);
        Assert.Same(first, provider.GetRequiredService<IConnectionMultiplexer>());
        Assert.Same(first, await connectionProvider.GetConnectionAsync(TestCancellationToken));
        Assert.NotNull(provider.GetRequiredService<IEmailVerificationTokenStore>());
    }

    [Fact(DisplayName =
        "🔐 Integration: KEYS command is strictly blocked on live Redis and throws RedisCommandException")]
    public async Task GetConnectionAsync_WhenExecutingBlockedCommand_ThrowsRedisCommandException()
    {
        // Arrange
        var connection = await _sut.GetConnectionAsync(TestCancellationToken);
        var db = connection.GetDatabase();

        await db.StringSetAsync("test_key", "test_value");

        // Act
        var act = async () => await db.ExecuteAsync("KEYS", "*");

        // Assert
        await act.Should().ThrowAsync<RedisCommandException>()
            .WithMessage("*disabled*")
            .WithMessage("*KEYS*");
    }
}
