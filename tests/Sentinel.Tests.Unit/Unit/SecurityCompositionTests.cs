using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Sentinel.Application.Auth.Handlers;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.Application.Common.Abstractions;
using Sentinel.Application.DependencyInjection;
using Sentinel.AspNetCore.Infrastructure;
using Sentinel.EntityFrameworkCore;
using Sentinel.EntityFrameworkCore.Extensions;
using Sentinel.Infrastructure.Auth;
using Sentinel.Infrastructure.Cryptography;
using Sentinel.Infrastructure.DependencyInjection;
using Sentinel.Redis;
using Sentinel.Redis.Extensions;
using Sentinel.Security.Abstractions.Idempotency;
using Sentinel.Security.Diagnostics;
using StackExchange.Redis;
using Blacklist = Sentinel.Security.Abstractions.Session.ISessionBlacklistCache;

namespace Sentinel.Tests.Unit.Unit;

public sealed class SecurityCompositionTests
{
    [Fact]
    public void Core_BindsExplicitConfigurationWithoutRequiringAHost()
    {
        var config = new ConfigurationManager
        {
            ["Cryptography:ActiveKeyId"] = "test",
            ["Cryptography:KeyRing:test"] = Convert.ToBase64String(new byte[32])
        };
        var services = new ServiceCollection();
        services.AddSentinelCore(config);
        using var provider = services.BuildServiceProvider();
        var encryption = provider.GetRequiredService<IEnvelopeEncryptionService>();
        Assert.Equal("value", encryption.Decrypt(encryption.Encrypt("value")));
    }

    [Fact]
    public void Core_UsesOneEncryptionInstanceAndResolvesEfStoresInRequestScopes()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Cryptography:ActiveKeyId"] = "test",
            ["Cryptography:KeyRing:test"] = Convert.ToBase64String(new byte[32])
        }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(config);
        services.AddSingleton(Mock.Of<IDbContextFactory<SentinelSecurityDbContext>>());
        services.AddEntityFrameworkSecurityCaches();
        services.AddSentinelCore(config);
        using var provider = services.BuildServiceProvider(new ServiceProviderOptions
        {
            ValidateOnBuild = true,
            ValidateScopes = true
        });
        var encryption = provider.GetRequiredService<AesGcmEncryptionService>();
        Assert.Same(encryption, provider.GetRequiredService<IEncryptionService>());
        Assert.Same(encryption, provider.GetRequiredService<IEnvelopeEncryptionService>());
        Assert.NotEmpty(provider.GetServices<IHostedService>());
        using var first = provider.CreateScope();
        using var second = provider.CreateScope();
        Assert.NotSame(first.ServiceProvider.GetRequiredService<TokenValidationService>(),
            second.ServiceProvider.GetRequiredService<TokenValidationService>());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void UmaHandler_DoesNotCaptureClientsAcrossRequests(bool bindOptions)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddScoped(_ => Mock.Of<IUmaPermissionService>());
        if (bindOptions)
        {
            services.AddApplicationLayer(new ConfigurationBuilder().Build());
        }
        else
        {
            services.AddApplicationLayer();
        }

        using var provider = services.BuildServiceProvider(validateScopes: true);
        using var first = provider.CreateScope();
        using var second = provider.CreateScope();
        Assert.NotSame(GetHandler(first), GetHandler(second));

        static UmaResourceAuthorizationHandler GetHandler(IServiceScope scope) =>
            scope.ServiceProvider.GetServices<IAuthorizationHandler>().OfType<UmaResourceAuthorizationHandler>().Single();
    }

    [Fact]
    public void Kestrel_RegistersConfiguratorUnderOptionsInterface()
    {
        var builder = new Mock<IWebHostBuilder>();
        var services = new ServiceCollection();
        builder.Setup(x => x.ConfigureServices(It.IsAny<Action<IServiceCollection>>()))
            .Callback<Action<IServiceCollection>>(register => register(services)).Returns(builder.Object);
        builder.Object.UseKestrelCertificateReloader();
        Assert.Contains(services, d => d.ServiceType == typeof(IConfigureOptions<KestrelServerOptions>));
    }

    [Fact]
    public void Redis_BindsSentinelOptionsAndRegistersALazySharedMultiplexer()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["EndPoint"] = "redis-0:26379,redis-1:26379",
            ["ServiceName"] = "mymaster",
            ["ConnectTimeout"] = "4200"
        }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddRedisSecurityCaches(config).AddRedisEmailVerificationTokens();
        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<RedisOptions>();
        Assert.Equal("mymaster", options.ServiceName);
        Assert.Equal(4200, options.ConnectTimeout);
        Assert.Contains(services, d => d.ServiceType == typeof(IConnectionMultiplexer)
            && d.Lifetime == ServiceLifetime.Singleton);
    }

    [Theory]
    [InlineData("Staging")]
    [InlineData("Production")]
    public void ReplayEnabledWithoutCache_FailsAtStartupAndDuringConstruction(string environment)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["FeatureFlags:Auth:JtiReplayEnforcement"] = "true"
        }).Build();
        var services = new ServiceCollection();
        services.AddScoped(_ => Mock.Of<IIdempotencyStore>());
        services.AddSingleton<IConfiguration>(config);
        using var provider = services.BuildServiceProvider(validateScopes: true);
        var env = Mock.Of<IWebHostEnvironment>(e => e.EnvironmentName == environment);
        var filter = new SecurityInvariantsStartupFilter(provider, env);
        Assert.Contains("IJtiReplayCache", Assert.Throws<InvalidOperationException>(() => filter.Configure(_ => { })).Message);
        Assert.Throws<InvalidOperationException>(() => new TokenValidationService(env, Mock.Of<Blacklist>(),
            NullLogger<TokenValidationService>.Instance, configuration: config));
    }

    [Fact]
    public void Production_RequiresThePrivacyHasher()
    {
        var env = Mock.Of<IWebHostEnvironment>(e => e.EnvironmentName == Environments.Production);
        var services = new ServiceCollection();
        services.AddSingleton(Mock.Of<IIdempotencyStore>());
        services.AddSingleton<IPrivacyPreservingHasher, BypassPrivacyPreservingHasher>();
        using var unsafeProvider = services.BuildServiceProvider();
        var filter = new SecurityInvariantsStartupFilter(unsafeProvider, env);
        Assert.Contains("PrivacyPreservingHasher", Assert.Throws<InvalidOperationException>(() => filter.Configure(_ => { })).Message);

        services.AddSingleton<IPrivacyKeyManager, TestKeyManager>();
        services.AddSingleton<IPrivacyPreservingHasher, PrivacyPreservingHasher>();
        using var provider = services.BuildServiceProvider();
        new SecurityInvariantsStartupFilter(provider, env).Configure(_ => { });
    }

    private sealed class TestKeyManager : IPrivacyKeyManager
    {
        public ReadOnlySpan<byte> GetMasterPepper() => Pepper;

        private static readonly byte[] Pepper = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
    }
}
