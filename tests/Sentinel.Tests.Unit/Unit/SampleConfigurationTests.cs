using System.Security.Cryptography;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Sentinel.Tests.Unit.Unit;

public sealed class SampleConfigurationTests
{
    [Theory]
    [InlineData("Sentinel:PrivacyPepper", "")]
    [InlineData("Sentinel:PrivacyPepper", "bad-key")]
    [InlineData("Keycloak:RequireHttpsMetadata", "false")]
    [InlineData("Security:TestPublicKey", "test")]
    [InlineData("Keycloak:Authority", "http://issuer.invalid")]
    [InlineData("Cryptography:KeyRing:default", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    public async Task ProductionRejectsUnsafeSettings(string key, string value)
    {
        await using var factory = CreateFactory(key, value);
        var error = Assert.Throws<InvalidOperationException>(() => factory.CreateClient());
        Assert.Contains(key.Split(':')[0], error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ProductionOmitsDevelopmentEndpoints()
    {
        await using var factory = CreateFactory("Sentinel:Redis:EndPoint", "localhost:6379");
        using var client = factory.CreateClient();
        using var live = await client.GetAsync("/health/live", TestContext.Current.CancellationToken);
        live.EnsureSuccessStatusCode();
        foreach (var route in new[] { "/docs", "/openapi/v1.json", "/metrics" })
        {
            using var response = await client.GetAsync(route, TestContext.Current.CancellationToken);
            Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
        }
    }

    private static WebApplicationFactory<Program> CreateFactory(string key, string value) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(Environments.Production);
            builder.UseSetting("Sentinel:PrivacyPepper", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
            builder.UseSetting("Cryptography:KeyRing:default", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
            builder.UseSetting("Sentinel:Security:Captcha:SecretKey", "fixture");
            builder.UseSetting(key, value);
        });
}
