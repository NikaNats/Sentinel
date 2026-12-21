using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sentinel.Tests.Session.Helpers;

namespace Sentinel.Tests.Session;

/// <summary>
///     Guard clauses, error codes, optional binding and warning logs of <see cref="SessionManager" />.
///     These close the gaps that mutation testing found in the fail-closed suite.
/// </summary>
public sealed class SessionManagerGuardTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static SessionManager Create(bool requireBinding = true, ILogger<SessionManager>? logger = null,
        ISessionBlacklistCache? blacklist = null) =>
        new(blacklist ?? new MockSessionBlacklistCache(),
            Options.Create(new SessionManagementOptions { RequireDpopBinding = requireBinding }),
            logger ?? NullLogger<SessionManager>.Instance);

    [Fact]
    public void Constructor_RejectsMissingDependencies()
    {
        var blacklist = new MockSessionBlacklistCache();
        var options = Options.Create(new SessionManagementOptions());
        var logger = NullLogger<SessionManager>.Instance;

        FluentActions.Invoking(() => new SessionManager(null!, options, logger))
            .Should().Throw<ArgumentNullException>().WithParameterName("blacklist");
        FluentActions.Invoking(() => new SessionManager(blacklist, null!, logger))
            .Should().Throw<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new SessionManager(blacklist, options, null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("logger");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task RevokeSessionAsync_RejectsBlankSessionId_WithoutTouchingTheStore(string sessionId)
    {
        var blacklist = new MockSessionBlacklistCache();
        var manager = Create(blacklist: blacklist);

        var act = () => manager.RevokeSessionAsync(sessionId, DateTimeOffset.UtcNow.AddMinutes(5), Ct);

        await act.Should().ThrowAsync<ArgumentException>();
        blacklist.BlacklistedSessions.Should().BeEmpty();
    }

    [Fact]
    public async Task RevokeSessionAsync_WhenTheCallerCancels_Propagates()
    {
        var manager = Create();

        var act = () => manager.RevokeSessionAsync("sid-1", DateTimeOffset.UtcNow.AddMinutes(5),
            new CancellationToken(true));

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task IsSessionRevokedAsync_RejectsBlankSessionId(string sessionId)
    {
        var act = () => Create().IsSessionRevokedAsync(sessionId, Ct);

        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task IsSessionRevokedAsync_WhenTheStoreFails_ReturnsTheSanitizedErrorCode()
    {
        var blacklist = new MockSessionBlacklistCache
        {
            ExceptionToThrow = new InvalidOperationException("redis 10.0.0.5:6379 refused")
        };

        var result = await Create(blacklist: blacklist).IsSessionRevokedAsync("sid-1", Ct);

        result.IsSuccess.Should().BeFalse();
        result.ErrorMessage.Should().Be("revocation_check_unavailable");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void ValidateDpopBinding_RejectsBlankProofThumbprint(string thumbprint)
    {
        FluentActions.Invoking(() => Create().ValidateDpopBinding(thumbprint, "registered"))
            .Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void ValidateDpopBinding_AcceptsUnboundSession_WhenBindingIsOptional(string? sessionThumbprint)
    {
        Create(requireBinding: false).ValidateDpopBinding("proof-thumbprint", sessionThumbprint)
            .Should().BeTrue();
    }

    [Fact]
    public void ValidateDpopBinding_StillRejectsAMismatch_WhenBindingIsOptional()
    {
        Create(requireBinding: false).ValidateDpopBinding("proof-thumbprint", "other-thumbprint")
            .Should().BeFalse();
    }

    [Fact]
    public void ValidateDpopBinding_LogsAWarningOnlyForAMismatch()
    {
        var logger = new CountingLogger();
        var manager = Create(logger: logger);

        manager.ValidateDpopBinding("same", "same").Should().BeTrue();
        logger.Warnings.Should().Be(0);

        manager.ValidateDpopBinding("proof", "session").Should().BeFalse();
        logger.Warnings.Should().Be(1);
    }

    private sealed class CountingLogger : ILogger<SessionManager>
    {
        public int Warnings { get; private set; }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Warning)
            {
                Warnings++;
            }
        }
    }
}
