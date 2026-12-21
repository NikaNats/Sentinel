using System.Globalization;
using System.Security.Claims;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Sentinel.Infrastructure.Auth;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Security;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>Claim sanity checks, subject revocation and the opt-in access-token jti single-use enforcement.</summary>
public sealed class TokenValidationServiceReplayTests
{
    private readonly Mock<ISessionBlacklistCache> _blacklist = new();
    private readonly Mock<ISecurityEventEmitter> _emitter = new();
    private readonly Mock<IJtiReplayCache> _replay = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

    [Fact]
    public async Task MissingExp_IsRejected()
    {
        var result = await Create(false).ValidateAsync(Principal(("sub", "u")), new DefaultHttpContext(),
            CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureReason.Should().Be("Missing required exp claim.");
    }

    [Fact]
    public async Task NonNumericExp_IsRejected()
    {
        var result = await Create(false).ValidateAsync(Principal(("sub", "u"), ("exp", "tomorrow")),
            new DefaultHttpContext(), CancellationToken.None);

        result.FailureReason.Should().Be("Invalid exp claim.");
    }

    [Fact]
    public async Task NullPrincipal_Throws()
    {
        var act = async () => await Create(false).ValidateAsync(null!, new DefaultHttpContext(), CancellationToken.None);

        await act.Should().ThrowAsync<ArgumentNullException>();
    }

    [Fact]
    public async Task RevokedSubject_IsRejectedBeforeTheJtiIsConsumed()
    {
        _blacklist.Setup(x => x.IsBlacklistedAsync("u", It.IsAny<CancellationToken>())).ReturnsAsync(true);

        var result = await Create(true).ValidateAsync(Valid(("jti", "j1")), new DefaultHttpContext(),
            CancellationToken.None);

        result.FailureReason.Should().Be("User account has been globally revoked or locked.");
        _replay.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task TokenWithoutSubOrSid_SkipsTheBlacklistAndSucceeds()
    {
        var result = await Create(false).ValidateAsync(Principal(("exp", Exp())), new DefaultHttpContext(),
            CancellationToken.None);

        result.IsSuccess.Should().BeTrue();
        _blacklist.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task BlacklistOutage_FailsClosedWithTheException()
    {
        _blacklist.Setup(x => x.IsBlacklistedAsync("u", It.IsAny<CancellationToken>()))
            .ThrowsAsync(new SessionBlacklistUnavailableException("down"));

        var result = await Create(false).ValidateAsync(Valid(), new DefaultHttpContext(), CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureReason.Should().BeNull();
        result.FailureException.Should().BeOfType<SessionBlacklistUnavailableException>();
    }

    [Fact]
    public async Task EnforcementOn_MissingJti_IsRejected()
    {
        var result = await Create(true).ValidateAsync(Valid(), new DefaultHttpContext(), CancellationToken.None);

        result.FailureReason.Should().Be("Token is missing a jti claim.");
    }

    [Fact]
    public async Task EnforcementOn_FirstUse_ConsumesTheJtiUntilTokenExpiry()
    {
        var expiry = _time.GetUtcNow().AddMinutes(5);
        _replay.Setup(x => x.TryMarkUsedAsync("j1", expiry, It.IsAny<CancellationToken>())).ReturnsAsync(true);

        var result = await Create(true).ValidateAsync(Valid(("jti", "j1")), new DefaultHttpContext(),
            CancellationToken.None);

        result.IsSuccess.Should().BeTrue();
        _replay.VerifyAll();
        _emitter.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("azp")]
    [InlineData("client_id")]
    public async Task EnforcementOn_Replay_IsRejectedAndReported(string clientClaim)
    {
        _replay.Setup(x => x.TryMarkUsedAsync("j1", It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var result = await Create(true).ValidateAsync(Valid(("jti", "j1"), (clientClaim, "app")),
            new DefaultHttpContext(), CancellationToken.None);

        result.FailureReason.Should().Be("Token replay detected.");
        _emitter.Verify(x => x.EmitTokenReplay("j1", "u", "app", It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public async Task EnforcementOn_ReplayCacheOutage_FailsClosedWithTheException()
    {
        _replay.Setup(x => x.TryMarkUsedAsync("j1", It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new ReplayCacheUnavailableException("down"));

        var result = await Create(true).ValidateAsync(Valid(("jti", "j1")), new DefaultHttpContext(),
            CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureException.Should().BeOfType<ReplayCacheUnavailableException>();
    }

    [Fact]
    public async Task EnforcementOn_BlacklistedSession_IsStillRejectedAfterTheJtiCheck()
    {
        _replay.Setup(x => x.TryMarkUsedAsync("j1", It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        _blacklist.Setup(x => x.IsBlacklistedAsync("s", It.IsAny<CancellationToken>())).ReturnsAsync(true);

        var result = await Create(true).ValidateAsync(Valid(("jti", "j1")), new DefaultHttpContext(),
            CancellationToken.None);

        result.FailureReason.Should().Be("Session has been terminated.");
    }

    [Fact]
    public void EnforcementOn_WithoutReplayCache_RefusesToStartOutsideDevelopment()
    {
        var act = () => new TokenValidationService(_blacklist.Object, NullLogger<TokenValidationService>.Instance,
            _time, null, null, Flag(true));

        act.Should().Throw<InvalidOperationException>().WithMessage("*requires IJtiReplayCache*");
    }

    [Fact]
    public async Task EnforcementOn_WithoutReplayCache_IsToleratedOnlyInDevelopment()
    {
        var environment = new Mock<IHostEnvironment>();
        environment.SetupGet(x => x.EnvironmentName).Returns(Environments.Development);
        var sut = new TokenValidationService(environment.Object, _blacklist.Object,
            NullLogger<TokenValidationService>.Instance, _time, null, null, Flag(true));

        (await sut.ValidateAsync(Valid(), new DefaultHttpContext(), CancellationToken.None)).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void NullDependencies_AreRejected()
    {
        var noBlacklist = () => new TokenValidationService(null!, NullLogger<TokenValidationService>.Instance);
        var noLogger = () => new TokenValidationService(_blacklist.Object, null!);

        noBlacklist.Should().Throw<ArgumentNullException>();
        noLogger.Should().Throw<ArgumentNullException>();
    }

    private TokenValidationService Create(bool enforceJti) =>
        new(_blacklist.Object, NullLogger<TokenValidationService>.Instance, _time, _replay.Object, _emitter.Object,
            Flag(enforceJti));

    private static IConfiguration Flag(bool enforceJti) =>
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["FeatureFlags:Auth:JtiReplayEnforcement"] = enforceJti ? "true" : "false"
        }).Build();

    private string Exp() => _time.GetUtcNow().AddMinutes(5).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

    private ClaimsPrincipal Valid(params (string Type, string Value)[] extra) =>
        Principal([("sub", "u"), ("sid", "s"), ("exp", Exp()), .. extra]);

    private static ClaimsPrincipal Principal(params (string Type, string Value)[] claims) =>
        new(new ClaimsIdentity(claims.Select(c => new Claim(c.Type, c.Value)), "test"));
}
