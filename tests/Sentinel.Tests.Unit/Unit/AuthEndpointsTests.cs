using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using FluentAssertions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.Application.Auth.Models;
using Sentinel.Application.Common.Abstractions;
using Sentinel.AspNetCore;
using Sentinel.AspNetCore.Endpoints;
using Sentinel.AspNetCore.Errors;
using Sentinel.AspNetCore.Stores;
using Sentinel.Keycloak;
using Sentinel.Security.Abstractions.Idempotency;
using Sentinel.Security.Abstractions.Identity;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     Drives every /auth endpoint through the real routing, authorization, step-up and idempotency filters,
///     with the identity provider and stores mocked.
/// </summary>
public sealed class AuthEndpointsTests : IAsyncLifetime
{
    private const string Sub = "user-1";
    private const string Sid = "sid-current";

    private readonly Mock<ISessionBlacklistCache> _blacklist = new();
    private readonly Mock<IIdentityProvider> _identity = new();
    private readonly Mock<IPasswordStrengthValidator> _passwords = new();
    private readonly Mock<ITokenRefreshService> _refresh = new();
    private readonly Mock<IAuthRevocationService> _revocation = new() { CallBase = true };
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async ValueTask InitializeAsync()
    {
        _passwords.Setup(x => x.Validate(It.IsAny<string>())).Returns(PasswordStrengthValidationResult.Success());
        _revocation.Setup(x => x.GetActiveSessionsAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync([]);

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddAuthentication("Test")
            .AddScheme<AuthenticationSchemeOptions, HeaderAuthHandler>("Test", _ => { });
        builder.Services.AddAuthorization();
        builder.Services.ConfigureHttpJsonOptions(o =>
            o.SerializerOptions.TypeInfoResolverChain.Insert(0, AspNetCoreJsonContext.Default));
        builder.Services.Configure<KeycloakOptions>(o => o.SsoSessionMaxLifespanSeconds = 3600);
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<IIdempotencyStore>(new InMemoryIdempotencyStore());
        builder.Services.AddSingleton(_blacklist.Object);
        builder.Services.AddSingleton(_identity.Object);
        builder.Services.AddSingleton(_passwords.Object);
        builder.Services.AddSingleton(_refresh.Object);
        builder.Services.AddSingleton(_revocation.Object);

        _app = builder.Build();
        _app.UseAuthentication();
        _app.UseAuthorization();
        _app.MapGroup("/v1").MapAuthEndpoints();
        await _app.StartAsync(TestContext.Current.CancellationToken);
        _client = _app.GetTestClient();
    }

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }

    // ── refresh ──────────────────────────────────────────────────────────────

    [Fact]
    public async Task Refresh_WithoutToken_Returns400()
    {
        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/refresh", null, """{"refreshToken":" "}""");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        _refresh.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Refresh_Success_ReturnsRotatedTokens()
    {
        _refresh.Setup(x => x.RefreshTokenAsync("rt-1", string.Empty, It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new TokenRefreshResult(true, "at-2", "rt-2", false));

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/refresh", null, """{"refreshToken":"rt-1"}""");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        body.Should().Contain("\"access_token\":\"at-2\"").And.Contain("\"refresh_token\":\"rt-2\"");
    }

    [Fact]
    public async Task Refresh_PassesTheDpopHeaderToTheService()
    {
        _refresh.Setup(x => x.RefreshTokenAsync("rt-1", "proof", It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new TokenRefreshResult(false, null, null, false));

        using var request = Build(HttpMethod.Post, "/v1/auth/refresh", null, """{"refreshToken":"rt-1"}""");
        request.Headers.Add("DPoP", "proof");
        using var response = await _client.SendAsync(request, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        _refresh.VerifyAll();
    }

    [Fact]
    public async Task Refresh_SuccessWithoutAccessToken_IsNotReportedAsSuccess()
    {
        _refresh.Setup(x => x.RefreshTokenAsync("rt-1", It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new TokenRefreshResult(true, "", "rt-2", false));

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/refresh", null, """{"refreshToken":"rt-1"}""");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_ReuseDetected_ReturnsTokenTheftProblem()
    {
        _refresh.Setup(x => x.RefreshTokenAsync("rt-1", It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new TokenRefreshResult(false, null, null, true));

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/refresh", null, """{"refreshToken":"rt-1"}""");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))
            .Should().Contain(ErrorCodes.TokenTheftDetected);
    }

    // ── change password ──────────────────────────────────────────────────────

    [Fact]
    public async Task ChangePassword_RequiresAuthentication()
    {
        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password", null,
            """{"newPassword":"Strong$SecurePass9513"}""");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ChangePassword_WithoutStepUp_IsRejectedBeforeAnyChange()
    {
        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password",
            $"sub={Sub};sid={Sid};acr=acr1", """{"newPassword":"Strong$SecurePass9513"}""");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        _identity.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ChangePassword_EmptyPassword_Returns400()
    {
        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password", SteppedUp(),
            """{"newPassword":" "}""");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))
            .Should().Contain(ErrorCodes.InvalidRequest);
        _identity.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ChangePassword_WeakPassword_Returns400AndDoesNotTouchTheIdentityProvider()
    {
        _passwords.Setup(x => x.Validate("weak")).Returns(new PasswordStrengthValidationResult(false, "too weak"));

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password", SteppedUp(),
            """{"newPassword":"weak"}""");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))
            .Should().Contain(ErrorCodes.WeakPassword).And.Contain("too weak");
        _identity.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ChangePassword_WeakPasswordWithoutReason_UsesTheGenericDetail()
    {
        _passwords.Setup(x => x.Validate("weak")).Returns(new PasswordStrengthValidationResult(false, null));

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password", SteppedUp(),
            """{"newPassword":"weak"}""");

        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))
            .Should().Contain("does not meet security standards");
    }

    [Fact]
    public async Task ChangePassword_IdentityProviderFailure_Returns500AndRevokesNothing()
    {
        _identity.Setup(x => x.UpdatePasswordByUserIdAsync(Sub, "Strong$SecurePass9513", It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password", SteppedUp(),
            """{"newPassword":"Strong$SecurePass9513"}""");

        response.StatusCode.Should().Be(HttpStatusCode.InternalServerError);
        _revocation.Verify(x => x.RevokeAllSessionsAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task ChangePassword_Success_TargetsTheSubjectAndRevokesEverySession()
    {
        _identity.Setup(x => x.UpdatePasswordByUserIdAsync(Sub, "Strong$SecurePass9513", It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        _revocation.Setup(x => x.GetActiveSessionsAsync(Sub, It.IsAny<CancellationToken>()))
            .ReturnsAsync([new UserSessionInfo("sid-other", null, null, null, [])]);
        _revocation.Setup(x => x.RevokeAllSessionsAsync(Sub, It.IsAny<CancellationToken>())).ReturnsAsync(true);

        // preferred_username deliberately looks like someone else's e-mail: it must not be used for the lookup.
        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password",
            SteppedUp() + ";preferred_username=victim@example.com", """{"newPassword":"Strong$SecurePass9513"}""");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        _identity.Verify(x => x.UpdatePasswordAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
        VerifyBlacklisted("sid-other");
        VerifyBlacklisted(Sid);
    }

    [Fact]
    public async Task ChangePassword_WhenOtherSessionsCannotBeRevoked_FailsClosedButStillBlacklistsTheCurrentOne()
    {
        _identity.Setup(x => x.UpdatePasswordByUserIdAsync(Sub, It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        _revocation.Setup(x => x.RevokeAllSessionsAsync(Sub, It.IsAny<CancellationToken>())).ReturnsAsync(false);

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password", SteppedUp(),
            """{"newPassword":"Strong$SecurePass9513"}""");

        response.StatusCode.Should().Be(HttpStatusCode.InternalServerError);
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))
            .Should().Contain("other sessions could not be revoked");
        VerifyBlacklisted(Sid);
    }

    [Fact]
    public async Task ChangePassword_WithoutSid_StillSucceeds()
    {
        _identity.Setup(x => x.UpdatePasswordByUserIdAsync(Sub, It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        _revocation.Setup(x => x.RevokeAllSessionsAsync(Sub, It.IsAny<CancellationToken>())).ReturnsAsync(true);

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/change-password",
            $"sub={Sub};acr=acr3;auth_time={DateTimeOffset.UtcNow.ToUnixTimeSeconds()}",
            """{"newPassword":"Strong$SecurePass9513"}""");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        _blacklist.VerifyNoOtherCalls();
    }

    // ── logout ───────────────────────────────────────────────────────────────

    [Fact]
    public async Task Logout_WithoutSid_Returns400()
    {
        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/logout", $"sub={Sub}");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        _blacklist.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Logout_BlacklistsTheSessionEvenWhenTheIdentityProviderFails(bool providerSucceeded)
    {
        _revocation.Setup(x => x.RevokeSessionAsync(Sub, Sid, It.IsAny<CancellationToken>()))
            .ReturnsAsync(providerSucceeded);

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/logout", $"sub={Sub};sid={Sid}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        VerifyBlacklisted(Sid);
        _revocation.Verify(x => x.RevokeSessionAsync(Sub, Sid, It.IsAny<CancellationToken>()), Times.Once);
    }

    // ── sessions ─────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSessions_ReturnsOnlyTheCallersSessions()
    {
        _revocation.Setup(x => x.GetActiveSessionsAsync(Sub, It.IsAny<CancellationToken>()))
            .ReturnsAsync([new UserSessionInfo("sid-a", "10.0.0.1", null, null, ["web"])]);

        using var response = await SendAsync(HttpMethod.Get, "/v1/auth/sessions", $"sub={Sub}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).Should().Contain("sid-a");
    }

    [Fact]
    public async Task GetSessions_WithoutSub_Returns401()
    {
        using var response = await SendAsync(HttpMethod.Get, "/v1/auth/sessions", "acr=acr1");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        _revocation.Verify(x => x.GetActiveSessionsAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task RevokeSession_OwnedSession_Returns204()
    {
        _revocation.Setup(x => x.RevokeSessionAsync(Sub, "sid-a", It.IsAny<CancellationToken>())).ReturnsAsync(true);

        using var response = await SendAsync(HttpMethod.Delete, "/v1/auth/sessions/sid-a", $"sub={Sub}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task RevokeSession_NotOwnedOrUnknown_Returns404()
    {
        _revocation.Setup(x => x.RevokeSessionAsync(Sub, "sid-x", It.IsAny<CancellationToken>())).ReturnsAsync(false);

        using var response = await SendAsync(HttpMethod.Delete, "/v1/auth/sessions/sid-x", $"sub={Sub}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task RevokeSession_BlankSessionId_Returns400()
    {
        using var response = await SendAsync(HttpMethod.Delete, "/v1/auth/sessions/%20", $"sub={Sub}");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── logout-all ───────────────────────────────────────────────────────────

    [Fact]
    public async Task LogoutAll_Success_BlacklistsCurrentAndOtherSessions()
    {
        _revocation.Setup(x => x.GetActiveSessionsAsync(Sub, It.IsAny<CancellationToken>()))
            .ReturnsAsync([new UserSessionInfo("sid-other", null, null, null, [])]);
        _revocation.Setup(x => x.RevokeAllSessionsAsync(Sub, It.IsAny<CancellationToken>())).ReturnsAsync(true);

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/logout-all", $"sub={Sub};sid={Sid}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        VerifyBlacklisted(Sid);
        VerifyBlacklisted("sid-other");
    }

    [Fact]
    public async Task LogoutAll_ProviderFailure_Returns500()
    {
        _revocation.Setup(x => x.RevokeAllSessionsAsync(Sub, It.IsAny<CancellationToken>())).ReturnsAsync(false);

        using var response = await SendAsync(HttpMethod.Post, "/v1/auth/logout-all", $"sub={Sub}");

        response.StatusCode.Should().Be(HttpStatusCode.InternalServerError);
    }

    // ── delete account ───────────────────────────────────────────────────────

    [Fact]
    public async Task DeleteAccount_WhenSessionsCannotBeRevoked_DoesNotDelete()
    {
        _revocation.Setup(x => x.RevokeAllSessionsAsync(Sub, It.IsAny<CancellationToken>())).ReturnsAsync(false);

        using var response = await SendAsync(HttpMethod.Delete, "/v1/auth/account", $"sub={Sub};sid={Sid}");

        response.StatusCode.Should().Be(HttpStatusCode.InternalServerError);
        VerifyBlacklisted(Sid);
        _revocation.Verify(x => x.DeleteAccountAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData(true, HttpStatusCode.NoContent)]
    [InlineData(false, HttpStatusCode.InternalServerError)]
    public async Task DeleteAccount_ReportsTheDeletionOutcome(bool deleted, HttpStatusCode expected)
    {
        _revocation.Setup(x => x.RevokeAllSessionsAsync(Sub, It.IsAny<CancellationToken>())).ReturnsAsync(true);
        _revocation.Setup(x => x.DeleteAccountAsync(Sub, It.IsAny<CancellationToken>())).ReturnsAsync(deleted);

        using var response = await SendAsync(HttpMethod.Delete, "/v1/auth/account", $"sub={Sub}");

        response.StatusCode.Should().Be(expected);
    }

    // ── idempotency on the mutating endpoints ────────────────────────────────

    [Fact]
    public async Task MutatingEndpoint_WithoutIdempotencyKey_Returns400()
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/auth/logout-all");
        request.Headers.Add("X-Test-Claims", $"sub={Sub}");

        using var response = await _client.SendAsync(request, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        _revocation.VerifyNoOtherCalls();
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private static string SteppedUp() =>
        $"sub={Sub};sid={Sid};acr=acr3;auth_time={DateTimeOffset.UtcNow.ToUnixTimeSeconds()}";

    private void VerifyBlacklisted(string sessionId) =>
        _blacklist.Verify(x => x.BlacklistSessionAsync(sessionId, TimeSpan.FromHours(1), It.IsAny<CancellationToken>()),
            Times.AtLeastOnce);

    private Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string? claims, string? json = null)
    {
        var request = Build(method, path, claims, json);
        return _client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static HttpRequestMessage Build(HttpMethod method, string path, string? claims, string? json)
    {
        var request = new HttpRequestMessage(method, path);
        if (claims is not null)
        {
            request.Headers.Add("X-Test-Claims", claims);
        }

        if (method != HttpMethod.Get)
        {
            request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());
        }

        if (json is not null)
        {
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        return request;
    }

    /// <summary>Authenticates from an <c>X-Test-Claims: type=value;type=value</c> header.</summary>
    private sealed class HeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var header = Request.Headers["X-Test-Claims"].ToString();
            if (string.IsNullOrEmpty(header))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            var claims = header.Split(';').Select(pair => pair.Split('=', 2)).Select(kv => new Claim(kv[0], kv[1]));
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name)));
        }
    }
}
