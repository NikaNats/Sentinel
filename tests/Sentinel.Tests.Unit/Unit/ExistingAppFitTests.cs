using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Sentinel.AspNetCore.Extensions;
using Sentinel.AspNetCore.Middleware;
using Sentinel.Security.Abstractions.Nonce;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     How AddSentinel and UseSentinel behave in a host that already has its own authentication, authorization and
///     public endpoints. These tests record the current behaviour, including the conflicts.
/// </summary>
public sealed class ExistingAppFitTests
{
    private const string Own = "Own";

    /// <summary>Stands for an application's existing sign-in (API key, cookie): a header names the user.</summary>
    private sealed class OwnHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue("X-Own-User", out var user))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            var identity = new ClaimsIdentity([new Claim("sub", user.ToString()), new Claim("role", "staff")], Own);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Own)));
        }
    }

    private static WebApplicationBuilder Builder()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer();
        var config = builder.Configuration;
        config["Sentinel:Authority"] = "https://issuer.example";
        config["Sentinel:Audience"] = "api";
        config["Sentinel:Redis:EndPoint"] = "redis.example:6380";
        config["Sentinel:Redis:Password"] = Guid.NewGuid().ToString("N");
        config["Sentinel:Redis:UseSsl"] = "true";
        config["Sentinel:PrivacyPepper"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        return builder;
    }

    private static async Task<WebApplication> StartAsync(
        WebApplicationBuilder builder, Action<WebApplication> map, Action<WebApplication>? before = null)
    {
        builder.Services.AddSingleton(Mock.Of<IDpopNonceStore>());
        builder.Services.AddSingleton(Mock.Of<IJtiReplayCache>());
        builder.Services.AddSingleton(Mock.Of<ISessionBlacklistCache>());
        builder.Services.AddSingleton(Mock.Of<ISubjectRevocationStore>());
        var app = builder.Build();
        before?.Invoke(app);
        app.UseSentinel();
        map(app);
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static async Task<HttpStatusCode> GetAsync(WebApplication app, string url, bool ownUser = false)
    {
        using var client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (ownUser)
        {
            request.Headers.Add("X-Own-User", "alice");
        }

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private static AuthorizationPolicy OwnStaffPolicy() =>
        new AuthorizationPolicyBuilder(Own).RequireClaim("role", "staff").Build();

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConflictAnExistingDefaultJwtBearerSchemeBreaksTheHost(bool existingFirst)
    {
        var builder = Builder();
        if (existingFirst)
        {
            builder.Services.AddAuthentication().AddJwtBearer();
            builder.AddSentinel();
        }
        else
        {
            builder.AddSentinel();
            builder.Services.AddAuthentication().AddJwtBearer();
        }

        var error = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await using var app = await StartAsync(builder, a => a.MapGet("/private", () => "x"));
        });

        Assert.StartsWith("SNT010 ", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WorksARenamedJwtBearerSchemeWithItsOwnPolicy()
    {
        var ct = TestContext.Current.CancellationToken;
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = new ECDsaSecurityKey(signing) { KeyId = "partner" };
        var builder = Builder();
        builder.Services.AddAuthentication().AddJwtBearer("Partner", o =>
        {
            o.Configuration = new OpenIdConnectConfiguration();
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = "https://partner.example", ValidAudience = "partner", IssuerSigningKey = key
            };
        });
        builder.AddSentinel();
        var policy = new AuthorizationPolicyBuilder("Partner").RequireAuthenticatedUser().Build();
        await using var app = await StartAsync(builder, a =>
        {
            a.MapGet("/partner", () => "x").RequireAuthorization(policy);
            a.MapGet("/private", () => "x");
        });
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://partner.example",
            Audience = "partner",
            SigningCredentials = new SigningCredentials(key, "ES256")
        });
        using var client = app.GetTestClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", token);

        using var partner = await client.GetAsync("https://api.example/partner", ct);
        using var sentinel = await client.GetAsync("https://api.example/private", ct);

        Assert.Equal(HttpStatusCode.OK, partner.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, sentinel.StatusCode);
    }

    [Fact]
    public async Task WorksHealthChecksBeforeUseSentinelAnswerPlainHttp()
    {
        var builder = Builder();
        builder.Services.AddHealthChecks();
        builder.AddSentinel();
        await using var app = await StartAsync(builder, _ => { }, before: a => a.UseHealthChecks("/healthz"));

        Assert.Equal(HttpStatusCode.OK, await GetAsync(app, "http://api.example/healthz"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WorksAnOwnSchemeWithItsOwnPolicyKeepsWorking(bool existingFirst)
    {
        var builder = Builder();
        if (!existingFirst)
        {
            builder.AddSentinel();
        }

        // No default scheme is named here; the application selects its scheme in the policy.
        builder.Services.AddAuthentication().AddScheme<AuthenticationSchemeOptions, OwnHandler>(Own, null);
        builder.AddSentinel();
        await using var app = await StartAsync(builder, a =>
        {
            a.MapGet("/staff", () => "x").RequireAuthorization(OwnStaffPolicy());
            a.MapGet("/private", () => "x");
        });

        Assert.Equal(HttpStatusCode.OK, await GetAsync(app, "https://api.example/staff", ownUser: true));
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, "https://api.example/private", ownUser: true));
    }

    private static async Task<string> StartupErrorAsync(WebApplicationBuilder builder)
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await using var app = await StartAsync(builder, _ => { });
        });
        return error.Message;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConflictAnOwnDefaultSchemeStopsStartup(bool ownFirst)
    {
        var builder = Builder();
        if (!ownFirst)
        {
            builder.AddSentinel();
        }

        builder.Services.AddAuthentication(Own).AddScheme<AuthenticationSchemeOptions, OwnHandler>(Own, null);
        builder.AddSentinel();

        Assert.StartsWith("SNT011 ", await StartupErrorAsync(builder), StringComparison.Ordinal);
    }

    [Fact]
    public async Task WorksAnOwnSignInSchemeIsNotAConflict()
    {
        var builder = Builder();
        builder.Services.AddAuthentication(o => o.DefaultSignInScheme = Own)
            .AddScheme<AuthenticationSchemeOptions, OwnHandler>(Own, null);
        builder.AddSentinel();

        await using var app = await StartAsync(builder, a => a.MapGet("/public", () => "x").AllowAnonymous());

        Assert.Equal(HttpStatusCode.OK, await GetAsync(app, "https://api.example/public"));
    }

    [Fact]
    public async Task ConflictEndpointsNeedAllowAnonymousAndPlainHttpIsRefused()
    {
        var builder = Builder();
        builder.AddSentinel();
        await using var app = await StartAsync(builder, a =>
        {
            a.MapGet("/unmarked", () => "x");
            a.MapGet("/health", () => "x").AllowAnonymous();
        });

        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, "https://api.example/unmarked"));
        Assert.Equal(HttpStatusCode.OK, await GetAsync(app, "https://api.example/health"));
        Assert.Equal(HttpStatusCode.BadRequest, await GetAsync(app, "http://api.example/health"));
    }

    private static WebApplicationBuilder BuilderWithOwnFallback(bool ownFirst, bool allowOverride = false)
    {
        var own = OwnStaffPolicy();
        var builder = Builder();
        if (allowOverride)
        {
            builder.Configuration["Sentinel:AllowPolicyOverride"] = "true";
        }

        builder.Services.AddAuthentication().AddScheme<AuthenticationSchemeOptions, OwnHandler>(Own, null);
        if (!ownFirst)
        {
            builder.AddSentinel();
        }

        builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(own);
        builder.AddSentinel();
        return builder;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConflictAnOwnFallbackPolicyStopsStartup(bool ownFirst)
    {
        var builder = BuilderWithOwnFallback(ownFirst);

        Assert.StartsWith("SNT012 ", await StartupErrorAsync(builder), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WorksTheOverrideSettingKeepsTheLastRegisteredPolicy(bool ownFirst)
    {
        var builder = BuilderWithOwnFallback(ownFirst, allowOverride: true);

        await using var app = await StartAsync(builder, a => a.MapGet("/unmarked", () => "x"));

        Assert.Equal(ownFirst ? HttpStatusCode.Unauthorized : HttpStatusCode.OK,
            await GetAsync(app, "https://api.example/unmarked", ownUser: true));
    }

    [Fact]
    public async Task WorksAPolicyCombinedWithSentinelsStartsAndKeepsItsRules()
    {
        var builder = Builder();
        builder.AddSentinel();
        builder.Services.AddAuthorization(o => o.FallbackPolicy =
            new AuthorizationPolicyBuilder().Combine(o.FallbackPolicy!).RequireClaim("role", "staff").Build());

        await using var app = await StartAsync(builder, a => a.MapGet("/unmarked", () => "x"));

        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(app, "https://api.example/unmarked"));
    }

    [Fact]
    public async Task ConflictAnOwnDefaultPolicyStopsStartup()
    {
        var builder = Builder();
        builder.AddSentinel();
        builder.Services.AddAuthorizationBuilder().SetDefaultPolicy(
            new AuthorizationPolicyBuilder().RequireAuthenticatedUser().RequireClaim("acr").Build());

        Assert.StartsWith("SNT012 ", await StartupErrorAsync(builder), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConflictOnlyOneAuthorizationResultHandlerRuns(bool ownFirst)
    {
        var builder = Builder();
        var own = Mock.Of<IAuthorizationMiddlewareResultHandler>();
        if (ownFirst)
        {
            builder.Services.AddSingleton(own);
            builder.AddSentinel();
        }
        else
        {
            builder.AddSentinel();
            builder.Services.AddSingleton(own);
        }

        await using var app = await StartAsync(builder, _ => { });

        var active = app.Services.GetRequiredService<IAuthorizationMiddlewareResultHandler>();

        // Registered first, the application's handler is replaced. Registered last, step-up challenges are lost.
        Assert.Equal(ownFirst, active is StepUpAuthorizationResultHandler);
    }
}
