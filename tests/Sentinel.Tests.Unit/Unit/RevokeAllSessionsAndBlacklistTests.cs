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
        service.Setup(x => x.GetActiveSessionsAsync("sub-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync([Session("sid-a"), Session("sid-b")]);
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
        service.Setup(x => x.GetActiveSessionsAsync("sub-1", It.IsAny<CancellationToken>()))
            .ReturnsAsync([Session("sid-a")]);

        var act = () => service.Object.RevokeAllSessionsAndBlacklistAsync(
            "sub-1", (_, _) => throw new InvalidOperationException("down"), CancellationToken.None);

        await act.Should().ThrowAsync<InvalidOperationException>();
        service.Verify(x => x.RevokeAllSessionsAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task ReturnsIdentityProviderResult()
    {
        var service = new Mock<IAuthRevocationService>();
        service.Setup(x => x.GetActiveSessionsAsync("sub-1", It.IsAny<CancellationToken>())).ReturnsAsync([]);
        service.Setup(x => x.RevokeAllSessionsAsync("sub-1", It.IsAny<CancellationToken>())).ReturnsAsync(false);

        (await service.Object.RevokeAllSessionsAndBlacklistAsync(
            "sub-1", (_, _) => Task.CompletedTask, CancellationToken.None)).Should().BeFalse();
    }
}
