using System.Net;
using System.Net.Http.Json;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Sentinel.Keycloak;
using Sentinel.Keycloak.Handlers;
using Sentinel.Keycloak.Models;

namespace Sentinel.Tests.Unit.Auth;

/// <summary>
///     A cached admin token that Keycloak revoked or rotated before its expiry must not make every admin call
///     (logout-all, session listing, account deletion) fail until it expires.
/// </summary>
public sealed class KeycloakAdminTokenRetryTests : IDisposable
{
    private readonly List<IDisposable> _disposables = [];
    private readonly List<string?> _adminAuthorizations = [];
    private int _tokensIssued;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        foreach (var disposable in _disposables)
        {
            disposable.Dispose();
        }
    }

    private (KeycloakAuthRevocationService Service, KeycloakAdminTokenProvider Tokens) Create(
        Func<string, HttpResponseMessage> adminApi)
    {
        var options = Microsoft.Extensions.Options.Options.Create(new KeycloakOptions
        {
            Authority = "https://keycloak.local/realms/sentinel",
            Audience = "sentinel-api",
            Admin = new KeycloakAdminOptions { ClientId = "admin-cli", ClientSecret = "secret" }
        });

        var client = new HttpClient(new StubHandler(request =>
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal))
            {
                var token = $"admin-token-{Interlocked.Increment(ref _tokensIssued)}";
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new KeycloakToken { AccessToken = token, ExpiresIn = 3600 },
                        KeycloakJsonContext.Default.KeycloakToken)
                };
            }

            var bearer = request.Headers.Authorization?.Parameter;
            _adminAuthorizations.Add(bearer);
            return adminApi(bearer!);
        }));
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(x => x.CreateClient("keycloak-admin")).Returns(client);
        var tokens = new KeycloakAdminTokenProvider(factory.Object, options,
            NullLogger<KeycloakAdminTokenProvider>.Instance, TimeProvider.System);
        _disposables.Add(client);
        _disposables.Add(tokens);

        return (new KeycloakAuthRevocationService(client, factory.Object, tokens, options,
            NullLogger<KeycloakAuthRevocationService>.Instance), tokens);
    }

    private static HttpResponseMessage RejectFirstToken(string bearer, HttpStatusCode success) =>
        bearer == "admin-token-1"
            ? new HttpResponseMessage(HttpStatusCode.Unauthorized)
            : new HttpResponseMessage(success)
            {
                Content = new StringContent("[]", Encoding.UTF8, "application/json")
            };

    [Fact]
    public async Task LogoutAllRetriesOnceWithAFreshTokenAfter401()
    {
        var (service, _) = Create(bearer => RejectFirstToken(bearer, HttpStatusCode.NoContent));

        (await service.RevokeAllSessionsAsync("alice", Ct)).Should().BeTrue();
        _adminAuthorizations.Should().Equal("admin-token-1", "admin-token-2");
    }

    [Fact]
    public async Task SessionListingRetriesOnceWithAFreshTokenAfter401()
    {
        var (service, _) = Create(bearer => RejectFirstToken(bearer, HttpStatusCode.OK));

        (await service.TryGetActiveSessionsAsync("alice", Ct)).Should().NotBeNull();
        _adminAuthorizations.Should().Equal("admin-token-1", "admin-token-2");
    }

    [Fact]
    public async Task AccountDeletionRetriesOnceWithAFreshTokenAfter401()
    {
        var (service, _) = Create(bearer => RejectFirstToken(bearer, HttpStatusCode.NoContent));

        (await service.DeleteAccountAsync("alice", Ct)).Should().BeTrue();
        _adminAuthorizations.Should().Equal("admin-token-1", "admin-token-2");
    }

    [Fact]
    public async Task PersistentUnauthorizedIsReportedAsFailureAfterExactlyOneRetry()
    {
        var (service, _) = Create(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));

        (await service.RevokeAllSessionsAsync("alice", Ct)).Should().BeFalse();
        _adminAuthorizations.Should().HaveCount(2);
    }

    [Fact]
    public async Task ForbiddenIsNotRetried()
    {
        var (service, _) = Create(_ => new HttpResponseMessage(HttpStatusCode.Forbidden));

        (await service.RevokeAllSessionsAsync("alice", Ct)).Should().BeFalse();
        _adminAuthorizations.Should().ContainSingle();
    }

    [Fact]
    public async Task AdminAuthHandlerRetriesOnceWithAFreshTokenAfter401()
    {
        var (_, tokens) = Create(_ => new HttpResponseMessage(HttpStatusCode.OK));
        var seen = new List<string?>();
        using var handler = new KeycloakAdminAuthHandler(tokens)
        {
            InnerHandler = new StubHandler(request =>
            {
                seen.Add(request.Headers.Authorization?.Parameter);
                return new HttpResponseMessage(seen.Count == 1 ? HttpStatusCode.Unauthorized : HttpStatusCode.OK);
            })
        };
        using var invoker = new HttpMessageInvoker(handler);
        using var request = new HttpRequestMessage(HttpMethod.Put, "https://keycloak.local/admin/realms/sentinel/users/alice")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json")
        };

        using var response = await invoker.SendAsync(request, Ct);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        seen.Should().Equal("admin-token-1", "admin-token-2");
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) => Task.FromResult(respond(request));
    }
}
