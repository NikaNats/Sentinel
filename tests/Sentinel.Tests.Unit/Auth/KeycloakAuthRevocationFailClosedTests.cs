using System.Net;
using System.Net.Http.Json;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Sentinel.Keycloak;
using Sentinel.Keycloak.Models;

namespace Sentinel.Tests.Unit.Auth;

/// <summary>
///     Every revocation operation must report failure, without calling the admin API and without throwing,
///     when configuration is unusable, the admin token cannot be obtained or the transport fails.
/// </summary>
public sealed class KeycloakAuthRevocationFailClosedTests : IDisposable
{
    private readonly List<IDisposable> _disposables = [];
    private readonly List<HttpRequestMessage> _requests = [];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        foreach (var disposable in _disposables)
        {
            disposable.Dispose();
        }
    }

    private KeycloakAuthRevocationService Create(Func<HttpRequestMessage, HttpResponseMessage> adminApi,
        string authority = "https://keycloak.local/realms/sentinel", string audience = "sentinel-api",
        string adminSecret = "secret")
    {
        var options = Microsoft.Extensions.Options.Options.Create(new KeycloakOptions
        {
            Authority = authority,
            Audience = audience,
            Admin = new KeycloakAdminOptions { ClientId = "admin-cli", ClientSecret = adminSecret }
        });

        var client = new HttpClient(new StubHandler(request =>
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new KeycloakToken { AccessToken = "admin-token", ExpiresIn = 3600 },
                        KeycloakJsonContext.Default.KeycloakToken)
                };
            }

            _requests.Add(request);
            return adminApi(request);
        }));
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(x => x.CreateClient("keycloak-admin")).Returns(client);
        var tokens = new KeycloakAdminTokenProvider(factory.Object, options,
            NullLogger<KeycloakAdminTokenProvider>.Instance, TimeProvider.System);
        _disposables.Add(client);
        _disposables.Add(tokens);

        return new KeycloakAuthRevocationService(client, factory.Object, tokens, options,
            NullLogger<KeycloakAuthRevocationService>.Instance);
    }

    private static HttpResponseMessage Sessions(string json) =>
        new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Theory]
    [InlineData("")]
    [InlineData("not a url")]
    public async Task UnusableAuthorityDisablesEveryOperationWithoutCallingKeycloak(string authority)
    {
        var service = Create(_ => new HttpResponseMessage(HttpStatusCode.NoContent), authority);

        (await service.GetActiveSessionsAsync("alice", Ct)).Should().BeEmpty();
        (await service.RevokeSessionAsync("alice", "sid-1", Ct)).Should().BeFalse();
        (await service.RevokeAllSessionsAsync("alice", Ct)).Should().BeFalse();
        (await service.DeleteAccountAsync("alice", Ct)).Should().BeFalse();
        _requests.Should().BeEmpty();
    }

    [Theory]
    [InlineData("", "sentinel-api")]
    [InlineData("https://keycloak.local/realms/sentinel", " ")]
    public async Task CurrentSessionRevocationNeedsAuthorityAndClientId(string authority, string audience)
    {
        var service = Create(_ => new HttpResponseMessage(HttpStatusCode.OK), authority, audience);

        (await service.RevokeCurrentSessionAsync("refresh-token", Ct)).Should().BeFalse();
        _requests.Should().BeEmpty();
    }

    [Fact]
    public async Task MissingAdminTokenDisablesAdminOperationsWithoutCallingTheAdminApi()
    {
        var service = Create(_ => new HttpResponseMessage(HttpStatusCode.NoContent), adminSecret: "");

        (await service.GetActiveSessionsAsync("alice", Ct)).Should().BeEmpty();
        (await service.RevokeSessionAsync("alice", "sid-1", Ct)).Should().BeFalse();
        (await service.RevokeAllSessionsAsync("alice", Ct)).Should().BeFalse();
        (await service.DeleteAccountAsync("alice", Ct)).Should().BeFalse();
        _requests.Should().BeEmpty();
    }

    [Fact]
    public async Task TransportFailureWhileListingSessionsYieldsAnEmptyList()
    {
        var service = Create(_ => throw new HttpRequestException("connection refused"));

        (await service.GetActiveSessionsAsync("alice", Ct)).Should().BeEmpty();
    }

    [Fact]
    public async Task MalformedSessionListYieldsAnEmptyList()
    {
        var service = Create(_ => Sessions("{ this is not json"));

        (await service.GetActiveSessionsAsync("alice", Ct)).Should().BeEmpty();
    }

    [Fact]
    public async Task TryGetActiveSessionsReportsUnknownWhenTheAdminTokenIsMissing()
    {
        var service = Create(_ => Sessions("[]"), adminSecret: "");

        (await service.TryGetActiveSessionsAsync("alice", Ct)).Should().BeNull();
        _requests.Should().BeEmpty();
    }

    [Fact]
    public async Task TryGetActiveSessionsReportsUnknownOnTransportFailure()
    {
        var service = Create(_ => throw new HttpRequestException("connection refused"));

        (await service.TryGetActiveSessionsAsync("alice", Ct)).Should().BeNull();
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task TryGetActiveSessionsReportsUnknownOnErrorStatus(HttpStatusCode status)
    {
        var service = Create(_ => new HttpResponseMessage(status));

        (await service.TryGetActiveSessionsAsync("alice", Ct)).Should().BeNull();
        (await service.GetActiveSessionsAsync("alice", Ct)).Should().BeEmpty();
    }

    [Fact]
    public async Task TryGetActiveSessionsReportsUnknownForAMalformedOrNullBody()
    {
        (await Create(_ => Sessions("{ this is not json")).TryGetActiveSessionsAsync("alice", Ct)).Should().BeNull();
        (await Create(_ => Sessions("null")).TryGetActiveSessionsAsync("alice", Ct)).Should().BeNull();
    }

    [Fact]
    public async Task TryGetActiveSessionsDistinguishesNoSessionsFromUnknown()
    {
        var service = Create(_ => Sessions("[]"));

        (await service.TryGetActiveSessionsAsync("alice", Ct)).Should().NotBeNull().And.BeEmpty();
    }

    [Fact]
    public async Task SessionsWithoutAnIdAreDropped()
    {
        var service = Create(_ => Sessions("""[{"id":"","clients":{}},{"id":"sid-1","start":1700000000000,"clients":{"web":"x"}}]"""));

        var sessions = await service.GetActiveSessionsAsync("alice", Ct);

        sessions.Should().ContainSingle().Which.SessionId.Should().Be("sid-1");
    }

    [Theory]
    [InlineData("", "sid-1")]
    [InlineData(" ", "sid-1")]
    [InlineData(".", "sid-1")]
    [InlineData("..", "sid-1")]
    [InlineData("alice", "")]
    [InlineData("alice", ".")]
    [InlineData("alice", "..")]
    public async Task SessionRevocationRejectsIdentifiersThatCouldRewriteTheAdminPath(string subject, string session)
    {
        var service = Create(_ => new HttpResponseMessage(HttpStatusCode.NoContent));

        (await service.RevokeSessionAsync(subject, session, Ct)).Should().BeFalse();
        _requests.Should().BeEmpty();
    }

    [Fact]
    public async Task TransportFailureWhileDeletingAnOwnedSessionReportsFailure()
    {
        var service = Create(request => request.Method == HttpMethod.Get
            ? Sessions("""[{"id":"sid-1","clients":{}}]""")
            : throw new HttpRequestException("connection reset"));

        (await service.RevokeSessionAsync("alice", "sid-1", Ct)).Should().BeFalse();
        _requests.Select(r => r.Method).Should().Equal(HttpMethod.Get, HttpMethod.Delete);
    }

    [Fact]
    public async Task SubjectIsEscapedSoItCannotAddressAnotherAdminResource()
    {
        var service = Create(_ => new HttpResponseMessage(HttpStatusCode.NoContent));

        (await service.RevokeAllSessionsAsync("alice/../bob", Ct)).Should().BeTrue();

        _requests.Should().ContainSingle().Which.RequestUri!.AbsoluteUri.Should()
            .Be("https://keycloak.local/admin/realms/sentinel/users/alice%2F..%2Fbob/logout");
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            try
            {
                return Task.FromResult(respond(request));
            }
            catch (Exception ex)
            {
                return Task.FromException<HttpResponseMessage>(ex);
            }
        }
    }
}
