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
using Sentinel.AspNetCore.Extensions;
using Sentinel.Security.Abstractions.Nonce;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Tests.Unit.Unit;

public sealed class BearerMigrationModeTests
{
    private const string Issuer = "https://issuer.example";
    private const string Target = "https://api.example/private";

    private static async Task<(WebApplication App, ECDsaSecurityKey IssuerKey, ECDsa Signing)> StartAsync(
        string? migrationValue, CancellationToken ct)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer().UseDefaultServiceProvider(o => o.ValidateScopes = true);
        var config = builder.Configuration;
        config["Sentinel:Authority"] = Issuer;
        config["Sentinel:Audience"] = "api";
        config["Sentinel:Redis:EndPoint"] = "redis.example:6380";
        config["Sentinel:Redis:Password"] = Guid.NewGuid().ToString("N");
        config["Sentinel:Redis:UseSsl"] = "true";
        config["Sentinel:PrivacyPepper"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        if (migrationValue is not null)
        {
            config["Sentinel:Migration:AllowUnboundBearer"] = migrationValue;
        }

        builder.AddSentinel();
        var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuerKey = new ECDsaSecurityKey(signing) { KeyId = "issuer" };
        builder.Services.Configure<JwtBearerOptions>("Bearer", o =>
        {
            o.Configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
            o.TokenValidationParameters.IssuerSigningKey = issuerKey;
        });
        builder.Services.AddSingleton(Mock.Of<IDpopNonceStore>());
        builder.Services.AddSingleton(Mock.Of<IJtiReplayCache>());
        builder.Services.AddSingleton(Mock.Of<ISessionBlacklistCache>());
        builder.Services.AddSingleton(Mock.Of<ISubjectRevocationStore>());
        var app = builder.Build();
        app.UseSentinel();
        app.MapGet("/private", () => "protected");
        await app.StartAsync(ct);
        return (app, issuerKey, signing);
    }

    private static string Token(ECDsaSecurityKey key, bool bound)
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "alice",
            ["sid"] = "session",
            ["acr"] = "acr3"
        };
        if (bound)
        {
            claims["cnf"] = new Dictionary<string, string> { ["jkt"] = "thumbprint" };
        }

        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = "api",
            SigningCredentials = new SigningCredentials(key, "ES256"),
            Claims = claims
        });
    }

    [Theory]
    [InlineData(null, false, HttpStatusCode.Unauthorized)]
    [InlineData("false", false, HttpStatusCode.Unauthorized)]
    [InlineData("true", false, HttpStatusCode.OK)]
    [InlineData("true", true, HttpStatusCode.Unauthorized)]
    public async Task BearerIsAcceptedOnlyForUnboundTokensWhenMigrationIsOn(
        string? setting, bool bound, HttpStatusCode expected)
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, key, signing) = await StartAsync(setting, ct);
        await using var _ = app;
        using var __ = signing;
        using var client = app.GetTestClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", Token(key, bound));

        using var response = await client.GetAsync(Target, ct);

        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task BearerWithDpopHeaderIsNotAcceptedAsUnbound()
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, key, signing) = await StartAsync("true", ct);
        await using var _ = app;
        using var __ = signing;
        using var client = app.GetTestClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", Token(key, bound: false));
        client.DefaultRequestHeaders.Add("DPoP", "ignored");

        using var response = await client.GetAsync(Target, ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task MissingTokenStaysUnauthorizedInMigrationMode()
    {
        var ct = TestContext.Current.CancellationToken;
        var (app, _, signing) = await StartAsync("true", ct);
        await using var _ = app;
        using var __ = signing;
        using var client = app.GetTestClient();

        using var response = await client.GetAsync(Target, ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public void InvalidMigrationSettingFailsStartup()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        var config = builder.Configuration;
        config["Sentinel:Authority"] = Issuer;
        config["Sentinel:Audience"] = "api";
        config["Sentinel:Redis:EndPoint"] = "redis.example:6380";
        config["Sentinel:Redis:Password"] = Guid.NewGuid().ToString("N");
        config["Sentinel:Redis:UseSsl"] = "true";
        config["Sentinel:PrivacyPepper"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        config["Sentinel:Migration:AllowUnboundBearer"] = "maybe";

        var error = Assert.Throws<InvalidOperationException>(() => builder.AddSentinel());

        Assert.StartsWith("SNT009 ", error.Message, StringComparison.Ordinal);
    }
}
