using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Sentinel.AspNetCore.Endpoints;
using Sentinel.AspNetCore.Extensions;
using Sentinel.Security.Abstractions.Nonce;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     The quick-start host (AddSentinel, UseSentinel) plus MapSentinelBackchannelLogout must revoke a session when
///     the identity provider posts a real, signed logout token. No test double replaces the validator.
/// </summary>
public sealed class BackchannelLogoutQuickStartTests
{
    private const string Issuer = "https://issuer.example";
    private const string LogoutUrl = "https://api.example/v1/auth/backchannel-logout";

    private static async Task<(WebApplication App, Mock<ISessionBlacklistCache> Blacklist, ECDsaSecurityKey Key, ECDsa Signing)>
        StartAsync(CancellationToken ct, string environment = "Production", string? logoutAudience = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = environment });
        builder.WebHost.UseTestServer().UseDefaultServiceProvider(o => { o.ValidateScopes = true; o.ValidateOnBuild = true; });
        var config = builder.Configuration;
        config["Sentinel:Authority"] = Issuer;
        config["Sentinel:Audience"] = "api";
        config["Sentinel:Redis:EndPoint"] = "redis.example:6380";
        config["Sentinel:Redis:Password"] = Guid.NewGuid().ToString("N");
        config["Sentinel:Redis:UseSsl"] = "true";
        config["Sentinel:PrivacyPepper"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        if (logoutAudience is not null)
        {
            config["Sentinel:Logout:Audience"] = logoutAudience;
        }

        builder.AddSentinel();

        var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = new ECDsaSecurityKey(signing) { KeyId = "issuer" };
        builder.Services.Configure<JwtBearerOptions>("Bearer", o =>
        {
            o.Configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
            o.TokenValidationParameters.IssuerSigningKey = key;
        });
        var blacklist = new Mock<ISessionBlacklistCache>();
        blacklist.Setup(b => b.BlacklistSessionAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        builder.Services.AddSingleton(Mock.Of<IDpopNonceStore>());
        builder.Services.AddSingleton(Mock.Of<IJtiReplayCache>());
        builder.Services.AddSingleton(blacklist.Object);
        builder.Services.AddSingleton(Mock.Of<ISubjectRevocationStore>());

        var app = builder.Build();
        app.UseSentinel();
        app.MapSentinelBackchannelLogout();
        await app.StartAsync(ct);
        return (app, blacklist, key, signing);
    }

    private static string LogoutToken(ECDsaSecurityKey key, string audience, bool withNonce = false)
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "alice",
            ["sid"] = "session-1",
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["events"] = new Dictionary<string, object> { ["http://schemas.openid.net/event/backchannel-logout"] = new Dictionary<string, object>() }
        };
        if (withNonce)
        {
            claims["nonce"] = "forbidden";
        }

        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = audience,
            SigningCredentials = new SigningCredentials(key, "ES256"),
            Claims = claims
        });
    }

    private static FormUrlEncodedContent Form(string token) =>
        new(new Dictionary<string, string> { ["logout_token"] = token });

    [Fact]
    public async Task SignedLogoutTokenRevokesTheSession()
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, blacklist, key, signing) = await StartAsync(ct);
        await using var _ = app;
        using var __ = signing;
        using var client = app.GetTestClient();

        using var response = await client.PostAsync(LogoutUrl, Form(LogoutToken(key, "api")), ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        blacklist.Verify(b => b.BlacklistSessionAsync("session-1", It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task DevelopmentHostStartsWithEveryRegistrationValidated()
    {
        // The packaged quick start runs in Development, where the container validates every registration
        // when the host is built. Registrations whose dependencies this host lacks would stop it from starting.
        var ct = TestContext.Current.CancellationToken;
        var (app, _, _, signing) = await StartAsync(ct, "Development");
        await using var _ = app;
        using var __ = signing;
    }

    [Theory]
    [InlineData("other-client", false)]
    [InlineData("api", true)]
    public async Task LogoutTokenForAnotherAudienceOrWithNonceIsRejected(string audience, bool withNonce)
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, blacklist, key, signing) = await StartAsync(ct);
        await using var _ = app;
        using var __ = signing;
        using var client = app.GetTestClient();

        using var response = await client.PostAsync(LogoutUrl, Form(LogoutToken(key, audience, withNonce)), ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        blacklist.Verify(b => b.BlacklistSessionAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData("browser", HttpStatusCode.OK, 1)]
    [InlineData("api", HttpStatusCode.BadRequest, 0)]
    public async Task ConfiguredLogoutAudienceReplacesTheApiAudienceForLogoutTokensOnly(
        string tokenAudience, HttpStatusCode expected, int revocations)
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, blacklist, key, signing) = await StartAsync(ct, logoutAudience: "browser");
        await using var _ = app;
        using var __ = signing;
        using var client = app.GetTestClient();

        using var response = await client.PostAsync(LogoutUrl, Form(LogoutToken(key, tokenAudience)), ct);

        Assert.Equal(expected, response.StatusCode);
        blacklist.Verify(b => b.BlacklistSessionAsync("session-1", It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()),
            revocations == 1 ? Times.Once() : Times.Never());
    }
}
