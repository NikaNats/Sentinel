using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Redis;
using Sentinel.Samples;
using StackExchange.Redis;

internal sealed class Probe : IDisposable
{
    private readonly ECDsa _issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _tls = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X509Certificate2 _certificate;
    private readonly ECDsaSecurityKey _signer;

    public Probe(WebApplicationBuilder builder)
    {
        _signer = new ECDsaSecurityKey(_issuer) { KeyId = "fixture" };
        builder.Services.Configure<JwtBearerOptions>("Bearer", options =>
        {
            options.Configuration = new OpenIdConnectConfiguration { Issuer = "https://issuer.example/realms/demo" };
            options.TokenValidationParameters.IssuerSigningKey = _signer;
        });
        var request = new CertificateRequest("CN=localhost", _tls, HashAlgorithmName.SHA256);
        using var temporary = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        _certificate = X509CertificateLoader.LoadPkcs12(temporary.Export(X509ContentType.Pfx), null);
        builder.WebHost.ConfigureKestrel(server =>
        {
            server.Listen(IPAddress.Loopback, 0);
            server.Listen(IPAddress.Loopback, 0, listener => listener.UseHttps(_certificate));
        });

        // Windows has no process-local SSL_CERT_FILE. Pin only the disposable fixture.
        if (OperatingSystem.IsWindows())
        {
            builder.Services.AddSingleton<IRedisConnectionProvider, FixtureRedis>();
        }
    }

    public async Task RunAsync(WebApplication app)
    {
        await app.StartAsync();
        try
        {
            using var client = new HttpClient(new HttpClientHandler
            {
                AllowAutoRedirect = false, UseProxy = false,
                ServerCertificateCustomValidationCallback = (_, cert, _, _) => _certificate.Equals(cert)
            });
            Uri Target(string scheme) => new(new Uri(app.Urls.Single(u => u.StartsWith(scheme + "://"))), "/private");
            using var plain = await client.GetAsync(Target("http"));
            Check(plain, HttpStatusCode.BadRequest);
            var target = Target("https");
            using var missing = await client.GetAsync(target);
            Check(missing, HttpStatusCode.Unauthorized);

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string Issue(ECDsa holder) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = "https://issuer.example/realms/demo", Audience = "api",
                SigningCredentials = new SigningCredentials(_signer, "ES256"),
                Claims = new Dictionary<string, object>
                {
                    ["sub"] = "alice", ["sid"] = "session", ["acr"] = "acr3",
                    ["cnf"] = new Dictionary<string, string>
                    {
                        ["jkt"] = Base64UrlEncoder.Encode(new ECDsaSecurityKey(holder).ComputeJwkThumbprint())
                    }
                }
            });
            var token = Issue(key);
            using var bearer = new HttpRequestMessage(HttpMethod.Get, target);
            bearer.Headers.Authorization = new("Bearer", token);
            using var rejected = await client.SendAsync(bearer);
            Check(rejected, HttpStatusCode.Unauthorized);

            var dpop = new DpopGet(target, key);
            using var first = await dpop.SendAsync(client, token, default);
            Check(first, HttpStatusCode.OK);
            if (await first.Content.ReadAsStringAsync() != "protected")
                throw new InvalidOperationException("Unexpected private response.");

            double[] times = new double[100];
            for (int i = 0; i < times.Length; i++)
            {
                long started = Stopwatch.GetTimestamp();
                using var result = await dpop.SendAsync(client, token, default);
                times[i] = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                Check(result, HttpStatusCode.OK);
            }
            Array.Sort(times);
            Console.WriteLine(FormattableString.Invariant($"HTTPS DPoP GET n=100 p50={times[49]:F2}ms p95={times[94]:F2}ms p99={times[98]:F2}ms"));

            using var challenge = dpop.CreateRequest(token, null);
            using var response = await client.SendAsync(challenge);
            Check(response, HttpStatusCode.Unauthorized);
            using var valid = dpop.CreateRequest(token, response.Headers.GetValues("DPoP-Nonce").Single());
            using var accepted = await client.SendAsync(valid);
            Check(accepted, HttpStatusCode.OK);
            using var replay = new HttpRequestMessage(HttpMethod.Get, target);
            replay.Headers.Authorization = valid.Headers.Authorization;
            replay.Headers.Add("DPoP", valid.Headers.GetValues("DPoP"));
            using var duplicate = await client.SendAsync(replay);
            Check(duplicate, HttpStatusCode.Unauthorized);

            // Each independent client serializes its own nonce chain.
            var clients = Enumerable.Range(0, 4).Select(async _ =>
            {
                using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var boundToken = Issue(holder);
                var caller = new DpopGet(target, holder);
                for (int i = 0; i < 50; i++)
                {
                    using var result = await caller.SendAsync(client, boundToken, default);
                    Check(result, HttpStatusCode.OK);
                }
            });
            await Task.WhenAll(clients);
            Console.WriteLine("HTTPS DPoP concurrent clients=4 successful requests=200");
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static void Check(HttpResponseMessage response, HttpStatusCode expected)
    {
        if (response.StatusCode != expected)
            throw new InvalidOperationException($"Expected {expected}, got {response.StatusCode}.");
    }

    public void Dispose()
    {
        _certificate.Dispose();
        _tls.Dispose();
        _issuer.Dispose();
    }

    private sealed class FixtureRedis(IConfiguration config) : IRedisConnectionProvider
    {
        private ConnectionMultiplexer? _connection;

        public async ValueTask<IConnectionMultiplexer> GetConnectionAsync(CancellationToken cancellationToken = default)
        {
            var options = ConfigurationOptions.Parse(config["Sentinel:Redis:EndPoint"]!);
            options.Ssl = true;
            options.Password = config["Sentinel:Redis:Password"];
            options.CertificateValidation += (_, cert, _, _) =>
                cert?.GetCertHashString(HashAlgorithmName.SHA256) == config["FixtureFingerprint"];
            return _connection ??= await ConnectionMultiplexer.ConnectAsync(options);
        }

        public async ValueTask DisposeAsync()
        {
            if (_connection != null)
                await _connection.DisposeAsync();
        }
    }
}
