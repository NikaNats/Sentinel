using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Sentinel.AspNetCore.Extensions;
using Sentinel.Security.Abstractions.Nonce;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Tests.Unit.Unit;

public sealed class ResourceServerTests
{
    private const string Issuer = "https://issuer.example";
    private const string Target = "https://api.example/private";

    private static WebApplicationBuilder Host()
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
        return builder;
    }

    [Theory]
    [InlineData("Authority", "http://issuer.example")]
    [InlineData("Authority", "https://user:password@issuer.example")]
    [InlineData("Audience", " ")]
    [InlineData("Audience", "api other")]
    [InlineData("Redis:EndPoint", "redis,ssl=false")]
    [InlineData("Redis:EndPoint", "redis.example:0")]
    [InlineData("Redis:EndPoint", "redis.example:65536")]
    [InlineData("Redis:EndPoint", "redis.example:6380,")]
    [InlineData("Redis:EndPoint", "password@redis.example:6380")]
    [InlineData("Redis:EndPoint", "rediss://redis.example:6380")]
    [InlineData("Redis:EndPoint", "redis.example:6380/0")]
    [InlineData("Redis:Password", "")]
    [InlineData("Redis:UseSsl", "false")]
    [InlineData("PrivacyPepper", "placeholder")]
    public void InvalidSettingsFailWithoutDisclosingValues(string key, string value)
    {
        var builder = Host();
        builder.Configuration["Sentinel:" + key] = value;
        var error = Assert.Throws<InvalidOperationException>(() => builder.AddSentinel());
        Assert.Matches("^SNT00[1-8] ", error.Message);
        Assert.Contains("Sentinel:" + key, error.Message);
        if (!string.IsNullOrWhiteSpace(value))
        {
            Assert.DoesNotContain(value, error.Message);
        }
    }

    [Theory]
    [InlineData("redis")]
    [InlineData("[::1]:6380")]
    [InlineData("redis-a:6380,redis-b:6380")]
    public void AcceptsRedisHosts(string endpoint)
    {
        var builder = Host();
        builder.Configuration["Sentinel:Redis:EndPoint"] = endpoint;
        Assert.Same(builder, builder.AddSentinel());
    }

    [Fact]
    public async Task MissingPipelineStopsStartup()
    {
        await using var app = Host().AddSentinel().Build();
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync(TestContext.Current.CancellationToken));
        Assert.Contains("UseSentinel", error.Message);
    }

    [Fact]
    public async Task DefaultPolicyRequiresProofAndAllowsExplicitPublicEndpoints()
    {
        var ct = TestContext.Current.CancellationToken;
        var builder = Host().AddSentinel().AddSentinel();
        using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var proofKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuerKey = new ECDsaSecurityKey(signingKey) { KeyId = "issuer" };
        var clientKey = new ECDsaSecurityKey(proofKey);
        builder.Services.Configure<JwtBearerOptions>("Bearer", o =>
        {
            o.Configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
            o.TokenValidationParameters.IssuerSigningKey = issuerKey;
        });
        var nonces = new Mock<IDpopNonceStore>();
        nonces.Setup(n => n.GetNonceAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())).ReturnsAsync("challenge");
        nonces.Setup(n => n.ConsumeNonceIfMatchesAsync(It.IsAny<string>(), "challenge", It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        var replay = new Mock<IJtiReplayCache>();
        replay.Setup(r => r.TryMarkUsedAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        builder.Services.AddSingleton(nonces.Object);
        builder.Services.AddSingleton(replay.Object);
        builder.Services.AddSingleton(Mock.Of<ISessionBlacklistCache>());
        builder.Services.AddSingleton(Mock.Of<ISubjectRevocationStore>());
        await using var app = builder.Build();
        app.UseSentinel().UseSentinel();
        app.MapGet("/private", () => "protected");
        app.MapGet("/live", () => "ok").AllowAnonymous();
        await app.StartAsync(ct);
        Assert.True(app.Services.GetRequiredService<IOptions<DPoPOptions>>().Value.RequireNonce);
        using var client = app.GetTestClient();
        using var plain = await client.GetAsync("http://api.example/private", ct);
        Assert.Equal(HttpStatusCode.BadRequest, plain.StatusCode);
        using var live = await client.GetAsync("https://api.example/live", ct);
        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
        using var missing = await client.GetAsync(Target, ct);
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        Assert.Contains(missing.Headers.WwwAuthenticate, header => header.Scheme == "DPoP");

        var handler = new JsonWebTokenHandler();
        var token = handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = "api",
            SigningCredentials = new SigningCredentials(issuerKey, "ES256"),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = "alice",
                ["sid"] = "session",
                ["acr"] = "acr3",
                ["cnf"] = new Dictionary<string, string> { ["jkt"] = Base64UrlEncoder.Encode(clientKey.ComputeJwkThumbprint()) }
            }
        });
        client.DefaultRequestHeaders.Authorization = new("Bearer", token);
        using var bearer = await client.GetAsync(Target, ct);
        Assert.Equal(HttpStatusCode.Unauthorized, bearer.StatusCode);
        client.DefaultRequestHeaders.Authorization = new("DPoP", token);
        var q = proofKey.ExportParameters(false).Q;
        var proof = handler.CreateToken(new SecurityTokenDescriptor
        {
            TokenType = "dpop+jwt",
            SigningCredentials = new SigningCredentials(clientKey, "ES256"),
            AdditionalHeaderClaims = new Dictionary<string, object>
            {
                ["jwk"] = new Dictionary<string, string>
                {
                    ["kty"] = "EC",
                    ["crv"] = "P-256",
                    ["x"] = Base64UrlEncoder.Encode(q.X),
                    ["y"] = Base64UrlEncoder.Encode(q.Y)
                }
            },
            Claims = new Dictionary<string, object>
            {
                ["htu"] = Target,
                ["htm"] = "GET",
                ["nonce"] = "challenge",
                ["jti"] = Guid.NewGuid().ToString("N"),
                ["ath"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(token)))
            }
        });
        client.DefaultRequestHeaders.Add("DPoP", proof);
        using var success = await client.GetAsync(Target, ct);
        Assert.Equal(HttpStatusCode.OK, success.StatusCode);
        Assert.Equal("protected", await success.Content.ReadAsStringAsync(ct));
    }
}
