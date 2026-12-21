using FluentAssertions;
using Moq;
using Sentinel.Application.Auth;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.Application.Auth.Models;

namespace Sentinel.Tests.Unit.Unit;

public sealed class RevokeAllSessionsAndBlacklistTests
{
    private static UserSessionInfo Session(string id) => new(id, null, null, null, []);

    [Fact]
    public async Task BlacklistsEverySessionBeforeLoggingTheUserOut()
    {
        var order = new List<string>();
        var service = new Mock<IAuthRevocationService>();
        service.Setup(x => x.TryGetActiveSessionsAsync("sub-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync((IReadOnlyCollection<UserSessionInfo>?)[Session("sid-a"), Session("sid-b")]);
        service.Setup(x => x.RevokeAllSessionsAsync("sub-1", It.IsAny<CancellationToken>()))
            .Callback(() => order.Add("logout"))
            .ReturnsAsync(true);

        var result = await service.Object.RevokeAllSessionsAndBlacklistAsync(
            "sub-1", (sid, _) => { order.Add(sid); return Task.CompletedTask; }, CancellationToken.None);

        result.Should().BeTrue();
        order.Should().Equal("sid-a", "sid-b", "logout");
    }

    [Fact]
    public async Task WhenBlacklistFails_DoesNotLogOutAndPropagates()
    {
        var service = new Mock<IAuthRevocationService>();
        service.Setup(x => x.TryGetActiveSessionsAsync("sub-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync((IReadOnlyCollection<UserSessionInfo>?)[Session("sid-a")]);

        var act = () => service.Object.RevokeAllSessionsAndBlacklistAsync(
            "sub-1", (_, _) => throw new InvalidOperationException("down"), CancellationToken.None);

        await act.Should().ThrowAsync<InvalidOperationException>();
        service.Verify(x => x.RevokeAllSessionsAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task ReturnsIdentityProviderResult()
    {
        var service = new Mock<IAuthRevocationService>();
        service.Setup(x => x.TryGetActiveSessionsAsync("sub-1", It.IsAny<CancellationToken>())).ReturnsAsync((IReadOnlyCollection<UserSessionInfo>?)[]);
        service.Setup(x => x.RevokeAllSessionsAsync("sub-1", It.IsAny<CancellationToken>())).ReturnsAsync(false);

        (await service.Object.RevokeAllSessionsAndBlacklistAsync(
            "sub-1", (_, _) => Task.CompletedTask, CancellationToken.None)).Should().BeFalse();
    }

    [Fact]
    public async Task WhenTheSessionListIsUnknown_FailsWithoutBlacklistingOrLoggingOut()
    {
        var blacklisted = new List<string>();
        var service = new Mock<IAuthRevocationService>();
        service.Setup(x => x.TryGetActiveSessionsAsync("sub-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync((IReadOnlyCollection<UserSessionInfo>?)null);
        service.Setup(x => x.RevokeAllSessionsAsync("sub-1", It.IsAny<CancellationToken>())).ReturnsAsync(true);

        var result = await service.Object.RevokeAllSessionsAndBlacklistAsync(
            "sub-1", (sid, _) => { blacklisted.Add(sid); return Task.CompletedTask; }, CancellationToken.None);

        // Logging the user out at the IdP while their sessions are unknown would leave the access tokens of
        // those sessions valid until expiry, with no way to retry the blacklist afterwards.
        result.Should().BeFalse();
        blacklisted.Should().BeEmpty();
        service.Verify(x => x.RevokeAllSessionsAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task DefaultTryGetActiveSessionsDelegatesToGetActiveSessions()
    {
        var service = new Mock<IAuthRevocationService> { CallBase = true };
        service.Setup(x => x.GetActiveSessionsAsync("sub-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync([Session("sid-a")]);

        var sessions = await service.Object.TryGetActiveSessionsAsync("sub-1", CancellationToken.None);

        sessions.Should().ContainSingle().Which.SessionId.Should().Be("sid-a");
    }
}
