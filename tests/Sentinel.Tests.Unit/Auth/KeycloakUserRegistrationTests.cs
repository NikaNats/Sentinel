using System.Net;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Sentinel.Keycloak.Services;
using Sentinel.Security.Abstractions.Identity;
using Sentinel.Security.Abstractions.Results;
using Sentinel.Security.Diagnostics;

namespace Sentinel.Tests.Unit.Auth;

/// <summary>Registration through the provider-neutral identity contracts, including consent evidence.</summary>
public sealed class KeycloakUserRegistrationTests : IDisposable
{
    private readonly List<string> _bodies = [];
    private readonly HttpClient _client;
    private readonly Mock<IPrivacyPreservingHasher> _hasher = new();
    private readonly List<string> _paths = [];
    private HttpStatusCode _status = HttpStatusCode.Created;

    public KeycloakUserRegistrationTests()
    {
        _hasher.Setup(x => x.HashIpAddress(It.IsAny<IPAddress>())).Returns((IPAddress ip) => $"hashed-{ip}");
        _client = new HttpClient(new RecordingHandler(this)) { BaseAddress = new Uri("https://idp/admin/realms/test/") };
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private KeycloakUserService Sut => new(_client, _hasher.Object, NullLogger<KeycloakUserService>.Instance);

    public void Dispose() => _client.Dispose();

    private static IdentityRegistration Registration(bool acceptedTerms = true, string sourceIp = "203.0.113.7") =>
        new("  Alice@Example.COM ", "  alice ", acceptedTerms, "2026-01", new DateTime(2026, 1, 2, 3, 4, 5), sourceIp);

    [Fact]
    public async Task RegistrationWithoutAcceptedTermsNeverReachesTheIdentityProvider()
    {
        var result = await Sut.CreateUserAsync(Registration(false), "test-only-password", Ct);

        result.IsSuccess.Should().BeFalse();
        result.ErrorMessage.Should().Be(SecurityErrors.TermsNotAcceptedMessage);
        _paths.Should().BeEmpty();
    }

    [Fact]
    public async Task RegistrationNormalizesIdentityAndRecordsConsentWithAHashedAddress()
    {
        var result = await Sut.CreateUserAsync(Registration(), "test-only-password", Ct);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().Be("new-user-id");
        _paths.Should().Equal("POST /admin/realms/test/users");
        var body = _bodies.Single();
        body.Should().Contain("\"alice@example.com\"").And.Contain("\"alice\"");
        body.Should().Contain("hashed-203.0.113.7").And.NotContain("\"203.0.113.7\"");
        body.Should().Contain("2026-01").And.Contain("2026-01-02T03:04:05");
    }

    [Theory]
    [InlineData("", "[anonymous]")]
    [InlineData("   ", "[anonymous]")]
    [InlineData("not-an-ip-address", "[error]")]
    public async Task UnusableSourceAddressIsRecordedAsAPlaceholderNotAsRawInput(string sourceIp, string recorded)
    {
        var result = await Sut.CreateUserAsync(Registration(sourceIp: sourceIp), "test-only-password", Ct);

        result.IsSuccess.Should().BeTrue();
        _bodies.Single().Should().Contain(recorded);
        _hasher.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HasherFailureDoesNotBlockRegistrationOrLeakTheAddress()
    {
        _hasher.Setup(x => x.HashIpAddress(It.IsAny<IPAddress>())).Throws(new ArgumentException("pepper missing"));

        var result = await Sut.CreateUserAsync(Registration(), "test-only-password", Ct);

        result.IsSuccess.Should().BeTrue();
        _bodies.Single().Should().Contain("[error]").And.NotContain("203.0.113.7");
    }

    [Fact]
    public async Task ProviderContractReturnsTheNewUserId()
    {
        IIdentityProvider provider = Sut;

        (await provider.CreateUserAsync(Registration(), "test-only-password", Ct)).Should().Be("new-user-id");
    }

    [Fact]
    public async Task ProviderContractThrowsWhenTermsWereNotAccepted()
    {
        IIdentityProvider provider = Sut;

        var act = () => provider.CreateUserAsync(Registration(false), "test-only-password", Ct);

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage(SecurityErrors.TermsNotAcceptedMessage);
    }

    [Fact]
    public async Task ProviderContractThrowsAGenericErrorWhenTheUserAlreadyExists()
    {
        _status = HttpStatusCode.Conflict;
        IIdentityProvider provider = Sut;

        var act = () => provider.CreateUserAsync(Registration(), "test-only-password", Ct);

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage(SecurityErrors.IdentityConflictMessage);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task BlankEmailLookupReturnsNothingWithoutCallingTheProvider(string email)
    {
        (await Sut.GetUserByEmailAsync(email, Ct)).Should().BeNull();

        _paths.Should().BeEmpty();
    }

    private sealed class RecordingHandler(KeycloakUserRegistrationTests owner) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            owner._paths.Add($"{request.Method} {request.RequestUri!.PathAndQuery}");
            if (request.Content is not null)
            {
                owner._bodies.Add(await request.Content.ReadAsStringAsync(cancellationToken));
            }

            var response = new HttpResponseMessage(owner._status);
            if (owner._status == HttpStatusCode.Created)
            {
                response.Headers.Location = new Uri("https://idp/admin/realms/test/users/new-user-id");
            }

            return response;
        }
    }
}
