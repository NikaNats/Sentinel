using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sentinel.AspNetCore.Extensions;
using Sentinel.Sample.LocalDemo;
using Sentinel.Security.Abstractions.Nonce;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Session;

const string Issuer = "https://issuer.example/demo";
const string Audience = "demo-api";

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    EnvironmentName = Environments.Development
});
builder.Logging.SetMinimumLevel(LogLevel.None);

// The same settings a real service supplies. Nothing listens at the Redis address: see the stores below.
builder.Configuration["Sentinel:Authority"] = Issuer;
builder.Configuration["Sentinel:Audience"] = Audience;
builder.Configuration["Sentinel:Redis:EndPoint"] = "localhost:1";
builder.Configuration["Sentinel:Redis:Password"] = "unused";
builder.Configuration["Sentinel:Redis:UseSsl"] = "true";
builder.Configuration["Sentinel:PrivacyPepper"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

builder.AddSentinel();

// Demo only: replace Redis and the identity provider with in-process stand-ins.
using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var signer = new ECDsaSecurityKey(issuerKey) { KeyId = "demo" };
builder.Services.TryAddSingleton(TimeProvider.System);
builder.Services.Replace(ServiceDescriptor.Singleton<IJtiReplayCache, InMemoryReplayCache>());
builder.Services.Replace(ServiceDescriptor.Singleton<IDpopNonceStore, InMemoryNonceStore>());
builder.Services.Replace(ServiceDescriptor.Singleton<ISessionBlacklistCache, InMemorySessionBlacklist>());
builder.Services.Replace(ServiceDescriptor.Singleton<ISubjectRevocationStore, InMemorySubjectRevocations>());
builder.Services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
{
    options.Configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
    options.TokenValidationParameters.IssuerSigningKey = signer;
});

using var certificate = CreateCertificate();
builder.WebHost.ConfigureKestrel(server =>
    server.Listen(IPAddress.Loopback, 0, listener => listener.UseHttps(certificate)));

await using var app = builder.Build();
app.UseSentinel();
app.MapGet("/private", () => "protected");

await app.StartAsync();
var passed = await new Walkthrough(new Uri(new Uri(app.Urls.Single()), "/private"), Issuer, Audience, signer, certificate,
    app.Services.GetRequiredService<ISessionBlacklistCache>()).RunAsync();
await app.StopAsync();
return passed ? 0 : 1;

static X509Certificate2 CreateCertificate()
{
    using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var now = DateTimeOffset.UtcNow;
    using var certificate = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256)
        .CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1));
    // Windows needs the key in a PKCS#12 container before Kestrel can use it.
    return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
}
