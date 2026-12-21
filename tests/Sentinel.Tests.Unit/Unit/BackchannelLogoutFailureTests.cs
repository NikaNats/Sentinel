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
        _validator.Setup(x => x.ValidateAndExtractSessionIdAsync("signed-logout-token", It.IsAny<CancellationToken>()))
            .ReturnsAsync("sid-1");

        var context = await PostAsync();

        context.Response.StatusCode.Should().Be(StatusCodes.Status200OK);
        _blacklist.Verify(x => x.BlacklistSessionAsync("sid-1", TimeSpan.FromSeconds(3600),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task BlacklistOutageReturns503SoTheIdentityProviderRetries()
    {
        _validator.Setup(x => x.ValidateAndExtractSessionIdAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync("sid-1");
        _blacklist.Setup(x => x.BlacklistSessionAsync("sid-1", It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new SessionBlacklistUnavailableException("blacklist store is down"));

        var context = await PostAsync();

        context.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
    }

    [Fact]
    public async Task RequestAbortedBeforeTheRevocationWasStoredIsNotAcknowledged()
    {
        using var cts = new CancellationTokenSource();
        _validator.Setup(x => x.ValidateAndExtractSessionIdAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Returns(async (string _, CancellationToken ct) =>
            {
                await cts.CancelAsync();
                ct.ThrowIfCancellationRequested();
                return "sid-1";
            });

        var context = await PostAsync(cts.Token);

        context.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        _blacklist.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task CancellationThatDidNotComeFromTheRequestIsTreatedAsAnUnexpectedError()
    {
        _validator.Setup(x => x.ValidateAndExtractSessionIdAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new OperationCanceledException("internal timeout"));

        var context = await PostAsync();

        context.Response.StatusCode.Should().Be(StatusCodes.Status200OK);
        _blacklist.VerifyNoOtherCalls();
    }
}
