using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotNet.Testcontainers.Builders;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Sentinel.Keycloak;
using Sentinel.Keycloak.Dpop;
using Xunit;

namespace Sentinel.Tests.Integration.Integration;

public sealed class KeycloakRefreshLifecycleTests
{
    [Fact]
    public async Task Refresh_RotatesWithRestoredKey_AndFailsAfterRevocation()
    {
        var ct = TestContext.Current.CancellationToken;
        var secret = Guid.NewGuid().ToString("N");
        var realm = $$"""
            {
              "realm":"verify","enabled":true,"sslRequired":"none",
              "revokeRefreshToken":true,"refreshTokenMaxReuse":0,
              "clients":[{
                "clientId":"probe","secret":"{{secret}}","publicClient":false,
                "serviceAccountsEnabled":true,"standardFlowEnabled":false,
                "attributes":{"client_credentials.use_refresh_token":"true","dpop.bound.access.tokens":"true"}
              }]
            }
            """;
        await using var container = new ContainerBuilder("quay.io/keycloak/keycloak:26.6.4")
            .WithPortBinding(8080, true)
            .WithResourceMapping(Encoding.UTF8.GetBytes(realm), "/opt/keycloak/data/import/verify.json")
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
            string original;
            string jkt;
            using (var key = new KeycloakDpopProofFactory(TimeProvider.System, path))
            using (var client = CreateClient(key))
            using (var grant = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["client_id"] = "probe", ["client_secret"] = secret
            }))
            using (var response = await client.PostAsync(url + "token", grant, ct))
            {
                response.EnsureSuccessStatusCode();
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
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

    private static HttpClient CreateClient(KeycloakDpopProofFactory key) =>
        new(new DpopProofDelegatingHandler(key) { InnerHandler = new HttpClientHandler { AllowAutoRedirect = false } });

    private static string Thumbprint(string token) =>
        new JsonWebToken(token).GetPayloadValue<JsonElement>("cnf").GetProperty("jkt").GetString()!;
}
