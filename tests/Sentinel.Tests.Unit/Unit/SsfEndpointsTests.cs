using System.Net;
using System.Net.Http.Json;
using System.Text;
using FluentAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using Sentinel.AspNetCore.Endpoints;
using Sentinel.SSF;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Abstractions.Results;
using Sentinel.Security.Abstractions.Session;
using Sentinel.Security.Abstractions.SSF;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     High-assurance security and functional tests for SSF (Shared Signals &amp; Events) endpoints (RFC 8936).
///     Verifies strict constant-time webhook authentication, route obfuscation under scanning,
///     and robust multi-format JSON/JWT payload parsing.
/// </summary>
public sealed class SsfEndpointsTests : IClassFixture<SsfEndpointsTests.LocalTestFactory>
{
    private const string ValidAuthToken = "hvs.secret-webhook-auth-token-999";
    private readonly LocalTestFactory _factory;

    public SsfEndpointsTests(LocalTestFactory factory)
    {
        _factory = factory;
        _factory.ResetMocks();
    }

    [Fact(DisplayName = "✅ SSF: Happy path raw JWT payload with valid webhook auth token returns 202 Accepted")]
    public async Task ReceiveEvent_WithValidRawJwt_Returns202Accepted()
    {
        // Arrange
        using var client = _factory.CreateClient();
        const string rawJwt = "eyJhbGciOiJQUzI1NiIsInR5cCI6InNlY2V2ZW50K2p3dCJ9.eyJqdGkiOiIxMjMifQ.sig";
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent(rawJwt, Encoding.UTF8, "application/secevent+jwt");
        request.Headers.Add("SSF-Auth-Token", ValidAuthToken);

        _factory.ProcessorMock
            .Setup(x => x.ProcessAsync(rawJwt, It.IsAny<CancellationToken>()))
            .ReturnsAsync(SecurityResult.CreateSuccess());

        // Act
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Accepted);
        _factory.ProcessorMock.Verify(x => x.ProcessAsync(rawJwt, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact(DisplayName = "✅ SSF: Happy path JSON payload with valid webhook auth token returns 202 Accepted")]
    public async Task ReceiveEvent_WithValidJsonPayload_Returns202Accepted()
    {
        // Arrange
        using var client = _factory.CreateClient();
        const string setToken = "eyJhbGciOiJQUzI1NiIsInR5cCI6InNlY2V2ZW50K2p3dCJ9.eyJqdGkiOiIxMjMifQ.sig";
        var payload = new SsfSetPayload(setToken);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = JsonContent.Create(payload, SsfJsonContext.Default.SsfSetPayload);
        request.Headers.Add("SSF-Auth-Token", ValidAuthToken);

        _factory.ProcessorMock
            .Setup(x => x.ProcessAsync(setToken, It.IsAny<CancellationToken>()))
            .ReturnsAsync(SecurityResult.CreateSuccess());

        // Act
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Accepted);
    }

    [Fact(DisplayName =
        "🔴 SSF: Spoofing protection - missing or mismatched auth token returns 404 Not Found to obfuscate route existence")]
    public async Task ReceiveEvent_WithInvalidAuthToken_Returns404NotFound()
    {
        // Arrange
        using var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent("some-set", Encoding.UTF8, "application/secevent+jwt");
        request.Headers.Add("SSF-Auth-Token", "wrong-token-value");

        // Act
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        _factory.ProcessorMock.Verify(x => x.ProcessAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact(DisplayName = "🔴 SSF: Feature disabled - must immediately return 404 Not Found")]
    public async Task ReceiveEvent_WhenSsfDisabled_Returns404NotFound()
    {
        // Arrange
        _factory.SsfOptionsValue = new SsfOptions
        {
            Enabled = false,
            RequireAuthToken = true,
            AuthToken = ValidAuthToken
        };

        using var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent("some-set", Encoding.UTF8, "application/secevent+jwt");
        request.Headers.Add("SSF-Auth-Token", ValidAuthToken);

        // Act
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Theory(DisplayName = "🔴 SSF: Processor validation failure returns 400 with the RFC 8935 error body")]
    [InlineData("invalid_key", "invalid_key")]
    [InlineData(null, "invalid_request")]
    public async Task ReceiveEvent_WhenProcessorFails_Returns400BadRequest(string? errorCode, string expected)
    {
        // Arrange
        using var client = _factory.CreateClient();
        const string rawJwt = "invalid-sig-jwt";
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent(rawJwt, Encoding.UTF8, "application/secevent+jwt");
        request.Headers.Add("SSF-Auth-Token", ValidAuthToken);

        _factory.ProcessorMock
            .Setup(x => x.ProcessAsync(rawJwt, It.IsAny<CancellationToken>()))
            .ReturnsAsync(SecurityResult.Failure("Invalid SET signature.") with { ErrorCode = errorCode });

        // Act
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        response.Content.Headers.ContentType!.MediaType.Should().Be("application/json");
        response.Content.Headers.ContentLanguage.Should().Equal("en");
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        body.Should().Be($$"""{"err":"{{expected}}","description":"Invalid SET signature."}""");
    }

    [Theory(DisplayName = "SSF: the stream's authorization_header authenticates the transmitter")]
    [InlineData("Bearer " + ValidAuthToken, HttpStatusCode.Accepted)]
    [InlineData("bearer " + ValidAuthToken, HttpStatusCode.Accepted)]
    [InlineData("Bearer wrong", HttpStatusCode.NotFound)]
    [InlineData("Bearer ", HttpStatusCode.NotFound)]
    [InlineData("Basic " + ValidAuthToken, HttpStatusCode.NotFound)]
    [InlineData(ValidAuthToken, HttpStatusCode.NotFound)]
    public async Task ReceiveEvent_WithAuthorizationHeader(string authorization, HttpStatusCode expected)
    {
        using var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent("jwt", Encoding.UTF8, "application/secevent+jwt");
        request.Headers.TryAddWithoutValidation("Authorization", authorization).Should().BeTrue();
        _factory.ProcessorMock
            .Setup(x => x.ProcessAsync("jwt", It.IsAny<CancellationToken>()))
            .ReturnsAsync(SecurityResult.CreateSuccess());

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(expected);
    }

    [Fact(DisplayName = "🔴 SSF: an event that could not be applied asks the transmitter to retry")]
    public async Task ReceiveEvent_WhenRetryable_Returns503Problem()
    {
        using var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent("jwt", Encoding.UTF8, "application/secevent+jwt");
        request.Headers.Add("SSF-Auth-Token", ValidAuthToken);
        _factory.ProcessorMock
            .Setup(x => x.ProcessAsync("jwt", It.IsAny<CancellationToken>()))
            .ReturnsAsync(SecurityResult.Failure("store down") with { IsRetryable = true });

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.ServiceUnavailable);
        response.Headers.RetryAfter!.Delta.Should().Be(TimeSpan.FromSeconds(5));
        response.Content.Headers.ContentType!.MediaType.Should().Be("application/problem+json");
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))
            .Should().NotContain("store down");
    }

    [Fact(DisplayName = "🔴 SSF: a wrong SSF-Auth-Token is not rescued by a valid Authorization header")]
    public async Task ReceiveEvent_WithConflictingCredentials_Returns404()
    {
        using var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent("jwt", Encoding.UTF8, "application/secevent+jwt");
        request.Headers.Add("SSF-Auth-Token", "wrong");
        request.Headers.Add("Authorization", $"Bearer {ValidAuthToken}");

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Theory(DisplayName = "🔴 SSF: Malformed JSON shapes return 400, never a host 5xx")]
    [InlineData("""{"set": 42}""")]
    [InlineData("""{"set": {"nested": true}}""")]
    [InlineData("""["not", "an", "object"]""")]
    [InlineData("\"just-a-string\"")]
    public async Task ReceiveEvent_WithNonStringOrNonObjectPayload_Returns400(string json)
    {
        using var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        request.Headers.Add("SSF-Auth-Token", ValidAuthToken);

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        _factory.ProcessorMock.Verify(x => x.ProcessAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact(DisplayName = "🔴 SSF: Oversized body is rejected without being processed")]
    public async Task ReceiveEvent_WithOversizedBody_Returns400()
    {
        using var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/ssf/events");
        request.Content = new StringContent(new string('a', 65 * 1024), Encoding.UTF8, "application/secevent+jwt");
        request.Headers.Add("SSF-Auth-Token", ValidAuthToken);

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        _factory.ProcessorMock.Verify(x => x.ProcessAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    // --- Isolated WebApplicationFactory ---
    public sealed class LocalTestFactory : WebApplicationFactory<Program>
    {
        public Mock<ISsfEventProcessor> ProcessorMock { get; } = new(MockBehavior.Strict);
        public SsfOptions SsfOptionsValue { get; set; } = new();

        public void ResetMocks()
        {
            ProcessorMock.Reset();

            SsfOptionsValue = new SsfOptions
            {
                Enabled = true,
                RequireAuthToken = true,
                AuthToken = ValidAuthToken
            };
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.ConfigureTestServices(services =>
            {
                var dbDependentServices = services.Where(d =>
                    d.ServiceType == typeof(ISessionBlacklistCache) ||
                    d.ServiceType == typeof(Application.Common.Abstractions.ISessionBlacklistCache) ||
                    d.ImplementationType?.Name == "HybridSessionBlacklistCache").ToList();

                foreach (var service in dbDependentServices)
                {
                    services.Remove(service);
                }

                var blacklistMock = new Mock<ISessionBlacklistCache>();
                services.AddSingleton(blacklistMock.Object);

                var appBlacklistMock = new Mock<Application.Common.Abstractions.ISessionBlacklistCache>();
                services.AddSingleton(appBlacklistMock.Object);

                services.AddSingleton(ProcessorMock.Object);

                var optionsMonitorMock = new Mock<IOptionsMonitor<SsfOptions>>();
                optionsMonitorMock.Setup(m => m.CurrentValue).Returns(() => SsfOptionsValue);
                services.AddSingleton(optionsMonitorMock.Object);
            });

            builder.Configure(app =>
            {
                app.UseRouting();
                app.UseEndpoints(endpoints =>
                {
                    var group = endpoints.MapGroup("v1");
                    group.MapSsfEndpoints();
                });
            });
        }
    }
}
