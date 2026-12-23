using System.Text;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using Sentinel.Application.Common.Abstractions;
using Sentinel.AspNetCore.Endpoints;
using Sentinel.Keycloak;
using Sentinel.Security.Abstractions.Exceptions;
using ISubjectRevocationStore = Sentinel.Security.Abstractions.Session.ISubjectRevocationStore;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     A logout token whose revocation could not be stored must not be acknowledged with 200: the identity
///     provider only retries on a failure status, and an acknowledged-but-lost logout leaves the session alive.
/// </summary>
public sealed class BackchannelLogoutFailureTests : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly Mock<ISessionBlacklistCache> _blacklist = new();
    private readonly RequestDelegate _endpoint;
    private readonly Mock<ILogoutTokenValidator> _validator = new();

    public BackchannelLogoutFailureTests()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.Services.Configure<KeycloakOptions>(o => o.SsoSessionMaxLifespanSeconds = 3600);
        builder.Services.AddSingleton(_validator.Object);
        builder.Services.AddSingleton(_blacklist.Object);
        _app = builder.Build();
        _app.MapGroup("/v1").MapBackchannelLogoutEndpoints();
        _endpoint = ((IEndpointRouteBuilder)_app).DataSources
            .SelectMany(source => source.Endpoints)
            .Single(e => e.DisplayName!.Contains("backchannel-logout", StringComparison.Ordinal))
            .RequestDelegate!;
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task<HttpContext> PostAsync(CancellationToken requestAborted = default)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Request.Method = HttpMethods.Post;
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("logout_token=signed-logout-token"));
        context.Response.Body = new MemoryStream();
        context.RequestAborted = requestAborted;
        await _endpoint(context);
        return context;
    }

    [Fact]
    public async Task ValidTokenIsAcknowledgedAfterTheSessionIsBlacklisted()
    {
        _validator.Setup(x => x.ValidateAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new LogoutTokenClaims("sid-1", null));

        var context = await PostAsync();

        context.Response.StatusCode.Should().Be(StatusCodes.Status200OK);
        _blacklist.Verify(x => x.BlacklistSessionAsync("sid-1", TimeSpan.FromSeconds(3600),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task BlacklistOutageReturns503SoTheIdentityProviderRetries()
    {
        _validator.Setup(x => x.ValidateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new LogoutTokenClaims("sid-1", null));
        _blacklist.Setup(x => x.BlacklistSessionAsync("sid-1", It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new SessionBlacklistUnavailableException("blacklist store is down"));

        var context = await PostAsync();

        context.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
    }

    [Fact]
    public async Task RequestAbortedBeforeTheRevocationWasStoredIsNotAcknowledged()
    {
        using var cts = new CancellationTokenSource();
        _validator.Setup(x => x.ValidateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Returns(async (string _, CancellationToken ct) =>
            {
                await cts.CancelAsync();
                ct.ThrowIfCancellationRequested();
                return new LogoutTokenClaims("sid-1", null);
            });

        var context = await PostAsync(cts.Token);

        context.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        _blacklist.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task CancellationThatDidNotComeFromTheRequestIsTreatedAsAnUnexpectedError()
    {
        _validator.Setup(x => x.ValidateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new OperationCanceledException("internal timeout"));

        var context = await PostAsync();

        context.Response.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        _blacklist.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task SubOnlyLogoutRevokesEveryTokenIssuedUpToNowInsteadOfBeingIgnored()
    {
        var subjects = new Mock<ISubjectRevocationStore>();
        await using var app = BuildApp(subjects.Object);
        _validator.Setup(x => x.ValidateAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new LogoutTokenClaims(null, "user-42"));
        var before = DateTimeOffset.UtcNow;

        var context = await PostAsync(app);

        context.Response.StatusCode.Should().Be(StatusCodes.Status200OK);
        subjects.Verify(x => x.RevokeTokensIssuedBeforeAsync("user-42",
            It.Is<DateTimeOffset>(at => at >= before && at <= DateTimeOffset.UtcNow),
            It.Is<DateTimeOffset>(until => until >= before.AddSeconds(3600)),
            It.IsAny<CancellationToken>()), Times.Once);
        _blacklist.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task SubOnlyLogoutIsAnchoredToTheLogoutTokenIssueTimeSoAReplayCannotRevokeALaterLogin()
    {
        var subjects = new Mock<ISubjectRevocationStore>();
        await using var app = BuildApp(subjects.Object);
        var loggedOutAt = DateTimeOffset.UtcNow.AddMinutes(-10);
        _validator.Setup(x => x.ValidateAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new LogoutTokenClaims(null, "user-42", loggedOutAt));

        var context = await PostAsync(app);

        context.Response.StatusCode.Should().Be(StatusCodes.Status200OK);
        subjects.Verify(x => x.RevokeTokensIssuedBeforeAsync("user-42", loggedOutAt,
            It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task EveryOutcomeIsCountedSeparatelySoARejectedLogoutIsNotMistakenForARevokedOne()
    {
        var results = new System.Collections.Concurrent.ConcurrentBag<string>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Name == "auth.backchannel_logout.requests")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var tag in tags)
            {
                results.Add((string)tag.Value!);
            }
        });
        listener.Start();

        _validator.Setup(x => x.ValidateAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new LogoutTokenClaims("sid-1", null));
        await PostAsync();
        _validator.Setup(x => x.ValidateAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync((LogoutTokenClaims?)null);
        await PostAsync();
        _validator.Setup(x => x.ValidateAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new LogoutTokenClaims("sid-2", null));
        _blacklist.Setup(x => x.BlacklistSessionAsync("sid-2", It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new SessionBlacklistUnavailableException("blacklist store is down"));
        await PostAsync();

        results.Should().Contain(["accepted", "rejected", "store_failure"]);
    }

    [Fact]
    public async Task SubOnlyLogoutWithoutASubjectStoreIsRejectedSoItIsNotSilentlyLost()
    {
        _validator.Setup(x => x.ValidateAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new LogoutTokenClaims(null, "user-42"));

        var context = await PostAsync();

        context.Response.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        _blacklist.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task SubOnlyLogoutStoreOutageReturns503SoTheIdentityProviderRetries()
    {
        var subjects = new Mock<ISubjectRevocationStore>();
        subjects.Setup(x => x.RevokeTokensIssuedBeforeAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(),
                It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new SessionBlacklistUnavailableException("store is down"));
        await using var app = BuildApp(subjects.Object);
        _validator.Setup(x => x.ValidateAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync(new LogoutTokenClaims(null, "user-42"));

        var context = await PostAsync(app);

        context.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
    }

    private WebApplication BuildApp(ISubjectRevocationStore subjects)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.Services.Configure<KeycloakOptions>(o => o.SsoSessionMaxLifespanSeconds = 3600);
        builder.Services.AddSingleton(_validator.Object);
        builder.Services.AddSingleton(_blacklist.Object);
        builder.Services.AddSingleton(subjects);
        var app = builder.Build();
        app.MapGroup("/v1").MapBackchannelLogoutEndpoints();
        return app;
    }

    private static async Task<HttpContext> PostAsync(WebApplication app)
    {
        var endpoint = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(source => source.Endpoints)
            .Single(e => e.DisplayName!.Contains("backchannel-logout", StringComparison.Ordinal))
            .RequestDelegate!;
        await using var scope = app.Services.CreateAsyncScope();
        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Request.Method = HttpMethods.Post;
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("logout_token=signed-logout-token"));
        context.Response.Body = new MemoryStream();
        await endpoint(context);
        return context;
    }
}
