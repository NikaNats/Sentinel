using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sentinel.AspNetCore.Extensions;
using Sentinel.Sample.LocalDemo;
using Sentinel.Samples;
using Sentinel.Security.Abstractions.Nonce;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Benchmarks;

/// <summary>
///     One authorized GET through the whole ASP.NET Core pipeline in memory: no sockets, no TLS, and in-process
///     stores in place of Redis. The DPoP rows include the client's own work of signing a new proof for every
///     request; the "Client only" row measures that work alone so it can be subtracted.
/// </summary>
[MemoryDiagnoser]
public class PipelineBenchmark : IDisposable
{
    private const string Issuer = "https://issuer.example/benchmark";
    private const string Audience = "api";
    private static readonly Uri Resource = new("https://localhost/private");

    private readonly ECDsa _issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly List<WebApplication> _hosts = [];
    private DpopGet _caller = null!;
    private HttpClient _bearer = null!;
    private HttpClient _handBuilt = null!;
    private HttpClient _sentinel = null!;
    private string _token = null!;

    [GlobalSetup]
    public async Task SetupAsync()
    {
        var signer = new ECDsaSecurityKey(_issuerKey) { KeyId = "benchmark" };
        _token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            Expires = DateTime.UtcNow.AddHours(4),
            SigningCredentials = new SigningCredentials(signer, SecurityAlgorithms.EcdsaSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = "alice",
                ["sid"] = "session",
                ["acr"] = "acr3",
                ["cnf"] = new Dictionary<string, string>
                {
                    ["jkt"] = Base64UrlEncoder.Encode(new ECDsaSecurityKey(_clientKey).ComputeJwkThumbprint())
                }
            }
        });
        _caller = new DpopGet(Resource, _clientKey);

        _bearer = await StartAsync(builder =>
        {
            builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
            {
                options.Authority = Issuer;
                options.Audience = Audience;
            });
            builder.Services.AddAuthorization();
        }, app => app.UseAuthentication().UseAuthorization(), signer);

        _handBuilt = await StartAsync(builder =>
        {
            builder.Services.AddHandBuiltDpop(Issuer, Audience);
            builder.Services.AddSingleton<Microsoft.IdentityModel.Dpop.IJtiReplayCache, InMemoryJtiReplayCache>();
        }, app => app.UseAuthentication().UseAuthorization(), signer);

        _sentinel = await StartAsync(builder =>
        {
            builder.Configuration["Sentinel:Authority"] = Issuer;
            builder.Configuration["Sentinel:Audience"] = Audience;
            builder.Configuration["Sentinel:Redis:EndPoint"] = "localhost:1";
            builder.Configuration["Sentinel:Redis:Password"] = "unused";
            builder.Configuration["Sentinel:Redis:UseSsl"] = "true";
            builder.Configuration["Sentinel:PrivacyPepper"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            builder.AddSentinel();
            builder.Services.TryAddSingleton(TimeProvider.System);
            builder.Services.Replace(ServiceDescriptor
                .Singleton<Security.Abstractions.Replay.IJtiReplayCache, InMemoryReplayCache>());
            builder.Services.Replace(ServiceDescriptor.Singleton<IDpopNonceStore, InMemoryNonceStore>());
            builder.Services.Replace(ServiceDescriptor.Singleton<ISessionBlacklistCache, InMemorySessionBlacklist>());
            builder.Services.Replace(ServiceDescriptor.Singleton<ISubjectRevocationStore, InMemorySubjectRevocations>());
        }, app => app.UseSentinel(), signer);

        // Fail fast: a host that accepts a token without its proof must not be compared as if it checked one.
        foreach (var host in new[] { _handBuilt, _sentinel })
        {
            if (await SendBearerAsync(host) != HttpStatusCode.Unauthorized ||
                (await _caller.SendAsync(host, _token, default)).StatusCode != HttpStatusCode.OK)
            {
                throw new InvalidOperationException("A DPoP host in the benchmark does not enforce the proof.");
            }
        }
    }

    [Benchmark(Baseline = true, Description = "JwtBearer, no DPoP")]
    public async Task<HttpStatusCode> JwtBearer() => EnsureOk(await SendBearerAsync(_bearer));

    [Benchmark(Description = "Client only: sign one proof")]
    public int ClientOnly()
    {
        using var request = _caller.CreateRequest(_token, "0123456789abcdef0123456789abcdef");
        return request.Headers.Count();
    }

    [Benchmark(Description = "JwtBearer + Microsoft.IdentityModel.Dpop, hand-built")]
    public async Task<HttpStatusCode> HandBuilt() => await SendProofAsync(_handBuilt);

    [Benchmark(Description = "Sentinel")]
    public async Task<HttpStatusCode> Sentinel() => await SendProofAsync(_sentinel);

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (!disposing)
        {
            return;
        }

        _bearer?.Dispose();
        _handBuilt?.Dispose();
        _sentinel?.Dispose();
        foreach (var host in _hosts)
        {
            host.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        _hosts.Clear();
        _clientKey.Dispose();
        _issuerKey.Dispose();
    }

    private async Task<HttpClient> StartAsync(
        Action<WebApplicationBuilder> services, Action<WebApplication> pipeline, SecurityKey signer)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        services(builder);
        builder.Services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
        {
            options.Configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
            options.TokenValidationParameters.IssuerSigningKey = signer;
        });
        var app = builder.Build();
        _hosts.Add(app);
        pipeline(app);
        app.MapGet("/private", () => "protected").RequireAuthorization();
        await app.StartAsync();
        return app.GetTestClient();
    }

    private async Task<HttpStatusCode> SendBearerAsync(HttpClient client)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Resource);
        request.Headers.Authorization = new("Bearer", _token);
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }

    private async Task<HttpStatusCode> SendProofAsync(HttpClient client)
    {
        using var response = await _caller.SendAsync(client, _token, default);
        return EnsureOk(response.StatusCode);
    }

    private static HttpStatusCode EnsureOk(HttpStatusCode status) =>
        status == HttpStatusCode.OK ? status : throw new InvalidOperationException($"Unexpected {(int)status}.");

    private sealed class InMemoryJtiReplayCache : Microsoft.IdentityModel.Dpop.IJtiReplayCache
    {
        private readonly ConcurrentDictionary<string, DateTimeOffset> _used = new(StringComparer.Ordinal);

        public Task<bool> TryAddAsync(string jti, DateTimeOffset expiration, CancellationToken cancellationToken) =>
            Task.FromResult(_used.TryAdd(jti, expiration));
    }
}
