using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Sentinel.Redis;
using Sentinel.Redis.Stores;
using Sentinel.Security.Abstractions.Exceptions;

namespace Sentinel.Tests.Unit.Unit;

public sealed class RedisReplayOutageTests
{
    [Fact]
    public async Task ConnectionFailureBlocksReplayChecksAndCleanup()
    {
        var provider = new Mock<IRedisConnectionProvider>();
        var outage = new TimeoutException();
        provider.Setup(x => x.GetConnectionAsync(It.IsAny<CancellationToken>())).ThrowsAsync(outage);
        var cache = new RedisJtiReplayCache(provider.Object, new RedisOptions(), NullLogger<RedisJtiReplayCache>.Instance);
        var ct = TestContext.Current.CancellationToken;
        var mark = await Assert.ThrowsAsync<ReplayCacheUnavailableException>(() =>
            cache.TryMarkUsedAsync("jti", DateTimeOffset.UtcNow.AddMinutes(1), ct));
        var cleanup = await Assert.ThrowsAsync<ReplayCacheUnavailableException>(() => cache.CleanupExpiredAsync(ct));
        Assert.Same(outage, mark.InnerException);
        Assert.Same(outage, cleanup.InnerException);
    }
}
