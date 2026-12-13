using System.Net;
using FluentAssertions;
using Moq;
using Sentinel.Keycloak.Services;

namespace Sentinel.Tests.Unit.Auth;

public sealed class KeycloakFederationServiceTests
{
    [Fact]
    public async Task ConfigureGoogleProviderAsync_WhenMissingConfig_ReturnsEarly()
    {
        var factory = new Mock<IHttpClientFactory>(MockBehavior.Strict);
        var sut = new KeycloakFederationService(factory.Object);

        // Act: Empty client ID
        await sut.ConfigureGoogleProviderAsync("", "secret", "flow");

        // Assert: Doesn't throw, just exits.
        factory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ConfigureGoogleProviderAsync_WhenProviderDoesNotExist_CallsPostToCreate()
    {
        var requestMethods = new List<HttpMethod>();
        using var handler = new StubHttpMessageHandler(req =>
        {
            requestMethods.Add(req.Method);
            if (req.Method == HttpMethod.Get)
            {
                return new HttpResponseMessage(HttpStatusCode.NotFound); // Triggers Create
            }

            return new HttpResponseMessage(HttpStatusCode.Created);
        });

        var sut = CreateService(handler);

        await sut.ConfigureGoogleProviderAsync("cli-id", "sec", "flow");

        requestMethods.Should().ContainInOrder(HttpMethod.Get, HttpMethod.Post);
    }

    [Fact]
    public async Task ConfigureGoogleProviderAsync_WhenProviderExists_CallsPutToUpdate()
    {
        var requestMethods = new List<HttpMethod>();
        using var handler = new StubHttpMessageHandler(req =>
        {
            requestMethods.Add(req.Method);
            if (req.Method == HttpMethod.Get)
            {
                return new HttpResponseMessage(HttpStatusCode.OK); // Triggers Update
            }

            return new HttpResponseMessage(HttpStatusCode.NoContent);
        });

        var sut = CreateService(handler);

        await sut.ConfigureGoogleProviderAsync("cli-id", "sec", "flow");

        requestMethods.Should().ContainInOrder(HttpMethod.Get, HttpMethod.Put);
    }

    private static KeycloakFederationService CreateService(HttpMessageHandler handler)
    {
        var factory = new Mock<IHttpClientFactory>(MockBehavior.Strict);
        factory.Setup(x => x.CreateClient("IIdentityFederationProvider"))
            .Returns(() => new HttpClient(handler, disposeHandler: false) { BaseAddress = new Uri("https://keycloak") });
        return new KeycloakFederationService(factory.Object);
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responseFactory)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
            => Task.FromResult(responseFactory(request));
    }
}
