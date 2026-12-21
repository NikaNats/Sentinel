using System.Globalization;
using System.Security.Claims;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Sentinel.Infrastructure.Auth;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Tests.Unit.Unit;

public sealed class TokenValidationServiceTests
{
    private readonly Mock<ISessionBlacklistCache> _sessionBlacklistMock;
    private readonly TokenValidationService _sut;
    private readonly FakeTimeProvider _timeProvider;

    public TokenValidationServiceTests()
    {
        _timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));
        _sessionBlacklistMock = new Mock<ISessionBlacklistCache>(MockBehavior.Strict);

        _sut = new TokenValidationService(
            _sessionBlacklistMock.Object,
            NullLogger<TokenValidationService>.Instance,
            _timeProvider);
    }

    [Fact(DisplayName = "⏱️ Temporal Boundary: Token is rejected exactly at expiry time")]
    public async Task ValidateAsync_WhenNowEqualsExpiry_ReturnsFailure()
    {
        var now = _timeProvider.GetUtcNow();
        var principal = BuildPrincipal(
            ("sub", "user-001"),
            ("exp", now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)));

        var result = await _sut.ValidateAsync(principal, new DefaultHttpContext(), CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureReason.Should().Be("Token is already expired.");
        result.FailureException.Should().BeNull();

        _sessionBlacklistMock.VerifyNoOtherCalls();
    }

    [Fact(DisplayName = "🔐 Session Blacklist: Terminated session MUST result in rejection")]
    public async Task ValidateAsync_WhenSessionBlacklisted_ReturnsSessionFailure()
    {
        var futureExp = _timeProvider.GetUtcNow().AddMinutes(5);
        const string sub = "user-revoked";
        const string sid = "sid-revoked";

        var principal = BuildPrincipal(
            ("sub", sub),
            ("sid", sid),
            ("exp", futureExp.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)));

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sid, It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        var result = await _sut.ValidateAsync(principal, new DefaultHttpContext(), CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureReason.Should().Be("Session has been terminated.");
        result.FailureException.Should().BeNull();

        _sessionBlacklistMock.Verify(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()), Times.Once);
        _sessionBlacklistMock.Verify(x => x.IsBlacklistedAsync(sid, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact(DisplayName = "🔐 Subject Blacklist: Globally revoked user MUST result in fail-fast rejection")]
    public async Task ValidateAsync_WhenSubjectBlacklisted_ReturnsSubjectFailure()
    {
        var futureExp = _timeProvider.GetUtcNow().AddMinutes(5);
        const string sub = "user-globally-blocked";
        const string sid = "sid-active";

        var principal = BuildPrincipal(
            ("sub", sub),
            ("sid", sid),
            ("exp", futureExp.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)));

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sid, It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var result = await _sut.ValidateAsync(principal, new DefaultHttpContext(), CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureReason.Should().Be("User account has been globally revoked or locked.");
        result.FailureException.Should().BeNull();

        _sessionBlacklistMock.Verify(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()), Times.Once);
        _sessionBlacklistMock.Verify(x => x.IsBlacklistedAsync(sid, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact(DisplayName = "⚠️ Fail-Closed: Cache outage during check throws and returns exception")]
    public async Task ValidateAsync_WhenSessionBlacklistUnavailable_ReturnsExceptionOutcome()
    {
        var blacklistError = new SessionBlacklistUnavailableException("Redis cluster unreachable");
        var futureExp = _timeProvider.GetUtcNow().AddMinutes(5);
        const string sub = "user-001";
        const string sid = "sid-unavailable";

        var principal = BuildPrincipal(
            ("sub", sub),
            ("sid", sid),
            ("exp", futureExp.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)));

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()))
            .ThrowsAsync(blacklistError);

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sid, It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var result = await _sut.ValidateAsync(principal, new DefaultHttpContext(), CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureReason.Should().BeNull();
        result.FailureException.Should().Be(blacklistError);
    }

    [Fact(DisplayName = "✓ Happy Path: Unexpired token with active session returns Success")]
    public async Task ValidateAsync_WhenClaimsAndStateAreValid_ReturnsSuccess()
    {
        var futureExp = _timeProvider.GetUtcNow().AddMinutes(5);
        const string sub = "user-authenticated";
        const string sid = "sid-active";

        var principal = BuildPrincipal(
            ("sub", sub),
            ("sid", sid),
            ("exp", futureExp.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)));

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sid, It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var result = await _sut.ValidateAsync(principal, new DefaultHttpContext(), CancellationToken.None);

        result.IsSuccess.Should().BeTrue();
        result.FailureReason.Should().BeNull();
        result.FailureException.Should().BeNull();

        _sessionBlacklistMock.Verify(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()), Times.Once);
        _sessionBlacklistMock.Verify(x => x.IsBlacklistedAsync(sid, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact(DisplayName = "✓ M2M Flow: Valid token without session (no 'sid') returns Success")]
    public async Task ValidateAsync_WhenSessionMissing_ReturnsSuccess()
    {
        var futureExp = _timeProvider.GetUtcNow().AddMinutes(5);
        const string sub = "m2m-client";

        var principal = BuildPrincipal(
            ("sub", sub),
            ("exp", futureExp.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)));

        _sessionBlacklistMock
            .Setup(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var result = await _sut.ValidateAsync(principal, new DefaultHttpContext(), CancellationToken.None);

        result.IsSuccess.Should().BeTrue();
        result.FailureReason.Should().BeNull();
        result.FailureException.Should().BeNull();

        _sessionBlacklistMock.Verify(x => x.IsBlacklistedAsync(sub, It.IsAny<CancellationToken>()), Times.Once);
    }

    private (TokenValidationService Sut, Mock<ISubjectRevocationStore> Store) WithSubjectRevocation(
        DateTimeOffset? revokedBefore)
    {
        var store = new Mock<ISubjectRevocationStore>(MockBehavior.Strict);
        store.Setup(x => x.GetTokensRevokedBeforeAsync("user-42", It.IsAny<CancellationToken>()))
            .ReturnsAsync(revokedBefore);
        _sessionBlacklistMock.Setup(x => x.IsBlacklistedAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);
        var sut = new TokenValidationService(_sessionBlacklistMock.Object,
            NullLogger<TokenValidationService>.Instance, _timeProvider, subjectRevocations: store.Object);
        return (sut, store);
    }

    private ClaimsPrincipal TokenIssuedAt(DateTimeOffset? issuedAt)
    {
        var claims = new List<(string Type, string Value)>
        {
            ("sub", "user-42"),
            ("sid", "sid-1"),
            ("exp", _timeProvider.GetUtcNow().AddMinutes(5).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture))
        };
        if (issuedAt is { } iat)
        {
            claims.Add(("iat", iat.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)));
        }

        return BuildPrincipal([.. claims]);
    }

    [Fact(DisplayName = "🔐 Subject logout: a token issued before the user's global logout is rejected")]
    public async Task ValidateAsync_WhenIssuedBeforeSubjectRevocation_ReturnsFailure()
    {
        var logoutAt = _timeProvider.GetUtcNow().AddMinutes(-1);
        var (sut, _) = WithSubjectRevocation(logoutAt);

        var result = await sut.ValidateAsync(TokenIssuedAt(logoutAt.AddMinutes(-2)), new DefaultHttpContext(),
            CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureReason.Should().Be("Session has been terminated.");
    }

    [Fact(DisplayName = "🔐 Subject logout: a token issued in the same second as the logout is rejected")]
    public async Task ValidateAsync_WhenIssuedInTheSameSecondAsSubjectRevocation_ReturnsFailure()
    {
        var logoutAt = _timeProvider.GetUtcNow().AddMinutes(-1).AddMilliseconds(500);
        var (sut, _) = WithSubjectRevocation(logoutAt);

        (await sut.ValidateAsync(TokenIssuedAt(logoutAt), new DefaultHttpContext(), CancellationToken.None))
            .IsSuccess.Should().BeFalse();
    }

    [Fact(DisplayName = "✓ Subject logout: a token from a later login keeps working (no lock-out)")]
    public async Task ValidateAsync_WhenIssuedAfterSubjectRevocation_ReturnsSuccess()
    {
        var logoutAt = _timeProvider.GetUtcNow().AddMinutes(-3);
        var (sut, _) = WithSubjectRevocation(logoutAt);

        (await sut.ValidateAsync(TokenIssuedAt(logoutAt.AddSeconds(1)), new DefaultHttpContext(), CancellationToken.None))
            .IsSuccess.Should().BeTrue();
    }

    [Fact(DisplayName = "🔐 Subject logout: a token without iat cannot prove it is newer and is rejected")]
    public async Task ValidateAsync_WhenIatMissingAndSubjectRevoked_ReturnsFailure()
    {
        var (sut, _) = WithSubjectRevocation(_timeProvider.GetUtcNow().AddMinutes(-1));

        (await sut.ValidateAsync(TokenIssuedAt(null), new DefaultHttpContext(), CancellationToken.None))
            .IsSuccess.Should().BeFalse();
    }

    [Fact(DisplayName = "✓ Subject logout: no recorded revocation leaves tokens untouched")]
    public async Task ValidateAsync_WhenNoSubjectRevocation_ReturnsSuccess()
    {
        var (sut, store) = WithSubjectRevocation(null);

        (await sut.ValidateAsync(TokenIssuedAt(null), new DefaultHttpContext(), CancellationToken.None))
            .IsSuccess.Should().BeTrue();
        store.Verify(x => x.GetTokensRevokedBeforeAsync("user-42", It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact(DisplayName = "⚠️ Fail-Closed: subject revocation store outage rejects the token")]
    public async Task ValidateAsync_WhenSubjectRevocationStoreDown_FailsClosed()
    {
        var (sut, store) = WithSubjectRevocation(null);
        store.Setup(x => x.GetTokensRevokedBeforeAsync("user-42", It.IsAny<CancellationToken>()))
            .ThrowsAsync(new SessionBlacklistUnavailableException("down"));

        var result = await sut.ValidateAsync(TokenIssuedAt(_timeProvider.GetUtcNow()), new DefaultHttpContext(),
            CancellationToken.None);

        result.IsSuccess.Should().BeFalse();
        result.FailureException.Should().BeOfType<SessionBlacklistUnavailableException>();
    }

    private static ClaimsPrincipal BuildPrincipal(params (string Type, string Value)[] claims) =>
        new(new ClaimsIdentity(claims.Select(x => new Claim(x.Type, x.Value)), "test"));
}
