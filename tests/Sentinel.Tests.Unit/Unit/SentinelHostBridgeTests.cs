using Microsoft.Extensions.DependencyInjection;
using Moq;
using Sentinel.AspNetCore.Extensions;
using ApplicationRevocation = Sentinel.Application.Auth.Interfaces.IAuthRevocationService;
using SecurityRevocation = Sentinel.Security.Abstractions.Security.IAuthRevocationService;

namespace Sentinel.Tests.Unit.Unit;

public sealed class SentinelHostBridgeTests
{
    [Fact(DisplayName = "🔴 Revocation bridge fails closed when the IdP reports failure")]
    public async Task RevocationBridge_WhenInnerReturnsFalse_Throws()
    {
        await using var provider = BuildProvider(revoked: false);
        using var scope = provider.CreateScope();
        var bridge = scope.ServiceProvider.GetRequiredService<SecurityRevocation>();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            bridge.RevokeAllSessionsAsync("user-1", TestContext.Current.CancellationToken));
    }

    [Fact(DisplayName = "✅ Revocation bridge completes when the IdP confirms revocation")]
    public async Task RevocationBridge_WhenInnerReturnsTrue_Completes()
    {
        await using var provider = BuildProvider(revoked: true);
        using var scope = provider.CreateScope();
        var bridge = scope.ServiceProvider.GetRequiredService<SecurityRevocation>();

        await bridge.RevokeAllSessionsAsync("user-1", TestContext.Current.CancellationToken);
    }

    [Fact(DisplayName = "✅ Host-provided implementations win over the bridges")]
    public void AddSentinelHostBridges_DoesNotOverrideHostRegistration()
    {
        var hostImpl = Mock.Of<SecurityRevocation>();
        var services = new ServiceCollection();
        services.AddSingleton(hostImpl);

        services.AddSentinelHostBridges();

        using var provider = services.BuildServiceProvider();
        Assert.Same(hostImpl, provider.GetRequiredService<SecurityRevocation>());
    }

    [Fact(DisplayName = "Revocation bridge blacklists every active session before the logout")]
    public async Task RevocationBridge_BlacklistsActiveSessionsFirst()
    {
        var order = new List<string>();
        var inner = new Mock<ApplicationRevocation> { CallBase = true };
        inner.Setup(x => x.GetActiveSessionsAsync("user-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync([new Sentinel.Application.Auth.Models.UserSessionInfo("sid-a", null, null, null, [])]);
        inner.Setup(x => x.RevokeAllSessionsAsync("user-1", It.IsAny<CancellationToken>()))
            .Callback(() => order.Add("logout")).ReturnsAsync(true);
        var blacklist = new Mock<Sentinel.Security.Abstractions.Session.ISessionBlacklistCache>();
        blacklist.Setup(x => x.BlacklistSessionAsync("sid-a", It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .Callback(() => order.Add("blacklist")).Returns(Task.CompletedTask);

        var services = new ServiceCollection();
        services.AddSingleton(inner.Object);
        services.AddSingleton(blacklist.Object);
        services.AddSentinelHostBridges();
        await using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        await scope.ServiceProvider.GetRequiredService<SecurityRevocation>()
            .RevokeAllSessionsAsync("user-1", TestContext.Current.CancellationToken);

        Assert.Equal(["blacklist", "logout"], order);
    }

    [Fact(DisplayName = "Session blacklist bridge converts the TTL and forwards lookups")]
    public async Task SessionBlacklistBridge_ForwardsToTheSecurityStore()
    {
        var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new Mock<TimeProvider>();
        time.Setup(x => x.GetUtcNow()).Returns(now);
        var store = new Mock<Sentinel.Security.Abstractions.Session.ISessionBlacklistCache>();
        store.Setup(x => x.IsBlacklistedAsync("sid", It.IsAny<CancellationToken>())).ReturnsAsync(true);
        var services = new ServiceCollection();
        services.AddSingleton(time.Object);
        services.AddSingleton(store.Object);
        services.AddSentinelHostBridges();
        await using var provider = services.BuildServiceProvider();
        var bridge = provider.GetRequiredService<Sentinel.Application.Common.Abstractions.ISessionBlacklistCache>();

        await bridge.BlacklistSessionAsync("sid", TimeSpan.FromHours(2), TestContext.Current.CancellationToken);

        store.Verify(x => x.BlacklistSessionAsync("sid", now.AddHours(2), It.IsAny<CancellationToken>()), Times.Once);
        Assert.True(await bridge.IsSessionBlacklistedAsync("sid", TestContext.Current.CancellationToken));
    }

    [Theory(DisplayName = "SSF bridge maps success, failure and retryability")]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task SsfBridge_MapsTheResult(bool success, bool retryable)
    {
        var inner = new Mock<Sentinel.Security.Abstractions.SSF.ISsfEventProcessor>();
        inner.Setup(x => x.ProcessAsync("set", It.IsAny<CancellationToken>()))
            .ReturnsAsync(success
                ? Sentinel.Security.Abstractions.Results.SecurityResult.CreateSuccess()
                : Sentinel.Security.Abstractions.Results.SecurityResult.Failure("nope") with { IsRetryable = retryable });
        var services = new ServiceCollection();
        services.AddSingleton(inner.Object);
        services.AddSentinelHostBridges();
        await using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var result = await scope.ServiceProvider
            .GetRequiredService<Sentinel.Application.Auth.Interfaces.ISsfEventProcessor>()
            .ProcessAsync("set", TestContext.Current.CancellationToken);

        Assert.Equal(success, result.IsSuccess);
        Assert.Equal(retryable, result.IsRetryable);
    }

    private static ServiceProvider BuildProvider(bool revoked)
    {
        var inner = new Mock<ApplicationRevocation> { CallBase = true };
        inner.Setup(x => x.RevokeAllSessionsAsync("user-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync(revoked);

        var services = new ServiceCollection();
        services.AddSingleton(inner.Object);
        services.AddSentinelHostBridges();
        return services.BuildServiceProvider();
    }
}
