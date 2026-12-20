using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotNet.Testcontainers.Builders;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Playwright;
using Sentinel.Tests.Integration.Federation;
using Sentinel.Keycloak;
using Sentinel.Keycloak.Dpop;
using Xunit;

namespace Sentinel.Tests.Integration.Integration;

public sealed class KeycloakRefreshLifecycleTests
{

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Refresh_RotatesWithRestoredKey_AndFailsAfterRevocation(bool browserLogin)
    {
        var ct = TestContext.Current.CancellationToken;
        var secret = Guid.NewGuid().ToString("N");
        var password = Guid.NewGuid().ToString("N");
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var listener = builder.Build();
        listener.MapGet("/callback", () => "OK");
        await listener.StartAsync(ct);
        var callback = listener.Urls.Single() + "/callback";
        var realm = $$"""
            {
              "realm":"verify","enabled":true,"sslRequired":"none",
              "revokeRefreshToken":true,"refreshTokenMaxReuse":0,
              "users":[{"username":"alice","enabled":true,"emailVerified":true,
                "email":"alice@example.test","firstName":"Alice","lastName":"Test",
                "credentials":[{"type":"password","value":"{{password}}","temporary":false}]}],
              "clients":[{
                "clientId":"probe","secret":"{{secret}}","publicClient":false,
                "serviceAccountsEnabled":true,"standardFlowEnabled":true,
                "redirectUris":["{{callback}}"],
                "attributes":{"pkce.code.challenge.method":"S256","client_credentials.use_refresh_token":"true","dpop.bound.access.tokens":"true"}
              }]
            }
            """;
        await using var container = new ContainerBuilder("quay.io/keycloak/keycloak:26.6.4")
            .WithPortBinding(8080, true)
            .WithResourceMapping(Encoding.UTF8.GetBytes(realm), DotNet.Testcontainers.Builders.FilePath.Of("/opt/keycloak/data/import/verify.json"), 0, 0, DotNet.Testcontainers.Configurations.UnixFileModes.UserRead | DotNet.Testcontainers.Configurations.UnixFileModes.GroupRead | DotNet.Testcontainers.Configurations.UnixFileModes.OtherRead)
            .WithCommand("start-dev", "--import-realm", "--features=dpop")
            .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(r =>
                r.ForPort(8080).ForPath("/realms/verify/.well-known/openid-configuration")))
            .Build();
        await container.StartAsync(ct);

        var authority = $"http://{container.Hostname}:{container.GetMappedPublicPort(8080)}/realms/verify";
        var url = authority + "/protocol/openid-connect/";
        var options = Options.Create(new KeycloakOptions
        {
            Authority = authority, Audience = "resource", ClientId = "probe", ClientSecret = secret
        });
        var path = Path.GetTempFileName();
        try
        {
            using var rsa = RSA.Create(2048);
            await File.WriteAllBytesAsync(path, rsa.ExportPkcs8PrivateKey(), ct);
            var nonce = Fapi2BrowserClient.GenerateNonce();
            var fields = browserLogin
                ? await LoginAsync(url, callback, nonce, password, ct)
                : new Dictionary<string, string> { ["grant_type"] = "client_credentials" };
            fields["client_id"] = "probe";
            fields["client_secret"] = secret;
            string original;
            string jkt;
            using (var key = new KeycloakDpopProofFactory(TimeProvider.System, path))
            using (var client = CreateClient(key))
            using (var grant = new FormUrlEncodedContent(fields))
            using (var response = await client.PostAsync(url + "token", grant, ct))
            {
                response.EnsureSuccessStatusCode();
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
                if (browserLogin)
                {
                    using var discovery = new HttpClient();
                    var jwks = new JsonWebKeySet(await discovery.GetStringAsync(url + "certs", ct));
                    var validation = await new JsonWebTokenHandler().ValidateTokenAsync(
                        body.RootElement.GetProperty("id_token").GetString()!, new TokenValidationParameters
                        {
                            ValidIssuer = authority, ValidAudience = "probe",
                            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                            IssuerSigningKeys = jwks.GetSigningKeys(), ValidateIssuerSigningKey = true
                        });
                    Assert.True(validation.IsValid);
                    Assert.Equal(nonce, validation.ClaimsIdentity.FindFirst("nonce")?.Value);
                    Assert.Equal("alice", validation.ClaimsIdentity.FindFirst("preferred_username")?.Value);
                }
                original = body.RootElement.GetProperty("refresh_token").GetString()!;
                jkt = Thumbprint(body.RootElement.GetProperty("access_token").GetString()!);
            }

            using var restored = new KeycloakDpopProofFactory(TimeProvider.System, path);
            using var http = CreateClient(restored);
            // RFC 9449 section 5 binds confidential refresh grants to client authentication.
            var invalid = Options.Create(new KeycloakOptions
            {
                Authority = authority, ClientId = "probe", ClientSecret = Guid.NewGuid().ToString("N")
            });
            var unauthorized = new KeycloakTokenRefreshService(http, invalid,
                NullLogger<KeycloakTokenRefreshService>.Instance);
            Assert.False((await unauthorized.RefreshTokenAsync(original, "", "", ct)).IsSuccess);

            var service = new KeycloakTokenRefreshService(http, options, NullLogger<KeycloakTokenRefreshService>.Instance);
            var result = await service.RefreshTokenAsync(original, "", "", ct);
            Assert.True(result.IsSuccess);
            Assert.NotEqual(original, result.RefreshToken);
            Assert.Equal(jkt, Thumbprint(result.AccessToken!));

            using var revoke = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = "probe", ["client_secret"] = secret,
                ["token_type_hint"] = "refresh_token", ["token"] = result.RefreshToken!
            });
            using var revoked = await http.PostAsync(url + "revoke", revoke, ct);
            revoked.EnsureSuccessStatusCode();
            Assert.False((await service.RefreshTokenAsync(result.RefreshToken!, "", "", ct)).IsSuccess);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static async Task<Dictionary<string, string>> LoginAsync(
        string url, string callback, string nonce, string password, CancellationToken ct)
    {
        var (verifier, challenge) = Fapi2BrowserClient.GeneratePkceS256();
        var state = Fapi2BrowserClient.GenerateState();
        using var playwright = await Playwright.CreateAsync().WaitAsync(ct);
        await using var browser = await playwright.Chromium.LaunchAsync().WaitAsync(ct);
        var page = await browser.NewPageAsync();
        await page.GotoAsync(url + "auth?client_id=probe&response_type=code&scope=openid%20profile" +
            $"&redirect_uri={Uri.EscapeDataString(callback)}&nonce={nonce}&state={state}" +
            $"&code_challenge={challenge}&code_challenge_method=S256");
        await page.FillAsync("#username", "alice");
        await page.FillAsync("#password", password);
        await page.ClickAsync("#kc-login");
        await page.WaitForURLAsync(callback + "**").WaitAsync(ct);
        var redirect = new Uri(page.Url);
        Assert.Equal(callback, redirect.GetLeftPart(UriPartial.Path));
        var query = System.Web.HttpUtility.ParseQueryString(redirect.Query);
        Assert.Equal(state, query["state"]);
        Assert.False(string.IsNullOrEmpty(query["code"]));
        return new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = query["code"]!,
            ["redirect_uri"] = callback, ["code_verifier"] = verifier
        };
    }

    private static HttpClient CreateClient(KeycloakDpopProofFactory key) =>
        new(new DpopProofDelegatingHandler(key) { InnerHandler = new HttpClientHandler { AllowAutoRedirect = false } });

    private static string Thumbprint(string token) =>
        new JsonWebToken(token).GetPayloadValue<JsonElement>("cnf").GetProperty("jkt").GetString()!;
}
