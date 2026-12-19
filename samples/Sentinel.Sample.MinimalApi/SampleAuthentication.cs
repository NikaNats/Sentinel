using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.AspNetCore.Authentication;
using Sentinel.Keycloak.Services;
using Sentinel.Security.Abstractions.Identity;

namespace Sentinel.Sample.MinimalApi;

internal static class SampleAuthentication
{
    public static X509Certificate2? AddSampleAuthentication(this WebApplicationBuilder builder)
    {
        var keycloakSection = builder.Configuration.GetSection("Keycloak");
        var isDevelopment = builder.Environment.IsDevelopment();
        var localCaPath = builder.Configuration["Security:TrustedRootCaPath"];
        var testPublicKey = builder.Configuration["Security:TestPublicKey"];
        var authority = keycloakSection["Authority"]?.TrimEnd('/');
        var audience = keycloakSection["Audience"];

        if (!Uri.TryCreate(authority, UriKind.Absolute, out var url) ||
            url.Scheme != Uri.UriSchemeHttps || string.IsNullOrWhiteSpace(audience))
            throw new InvalidOperationException("Set an HTTPS Keycloak:Authority and a Keycloak:Audience.");
        if (!isDevelopment && (!keycloakSection.GetValue("RequireHttpsMetadata", true) ||
            !builder.Configuration.GetValue("Sentinel:Keycloak:RequireHttpsMetadata", true)))
            throw new InvalidOperationException("Keycloak:RequireHttpsMetadata must be enabled.");
        if (!isDevelopment && !string.IsNullOrWhiteSpace(testPublicKey))
            throw new InvalidOperationException("Security:TestPublicKey is restricted to Development.");

        var trustedCa = string.IsNullOrWhiteSpace(localCaPath)
            ? null
            : X509CertificateLoader.LoadCertificateFromFile(localCaPath);

        var tls13HandlerFactory = () =>
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                SslOptions = new SslClientAuthenticationOptions
                {
                    EnabledSslProtocols = SslProtocols.Tls13,
                    CertificateRevocationCheckMode = isDevelopment
                        ? X509RevocationMode.NoCheck
                        : X509RevocationMode.Online
                }
            };

            if (trustedCa is not null)
            {
                handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    CustomTrustStore = { trustedCa },
                    RevocationMode = handler.SslOptions.CertificateRevocationCheckMode,
                    DisableCertificateDownloads = true
                };
            }

            return handler;
        };

        if (isDevelopment && builder.Configuration.GetValue<bool>("Fapi:EnableLocalResource"))
        {
            var secret = File.ReadAllText("/run/secrets/introspection").Trim();
            if (secret.Length != 64 || !secret.All(char.IsAsciiHexDigit))
                throw new InvalidOperationException("Invalid local introspection credential.");

            builder.Services.AddHttpClient("fapi-introspection", client =>
            {
                client.BaseAddress = new Uri($"{authority}/protocol/openid-connect/token/introspect");
                client.Timeout = TimeSpan.FromSeconds(5);
                client.MaxResponseContentBufferSize = 65536;
                client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                    "Basic", Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes($"sentinel-api:{secret}")));
            }).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);
        }

        var sharedTlsHandler = tls13HandlerFactory();
        builder.Services.AddSingleton<HttpMessageHandler>(sharedTlsHandler);

        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(options =>
            {
                options.MapInboundClaims = false;
                options.Authority = authority;
                options.Audience = audience;
                options.RequireHttpsMetadata = true;
                var discovery = new DiscoveryHandler(sharedTlsHandler,
                    builder.Configuration.GetValue<TimeSpan?>("Sentinel:DiscoveryTimeout"));
                options.BackchannelHttpHandler = discovery;
                options.BackchannelTimeout = TimeSpan.FromSeconds(15);

                var allowedIssuers = new List<string>();
                if (!string.IsNullOrWhiteSpace(authority))
                {
                    allowedIssuers.Add(authority);
                    if (isDevelopment && authority.Contains("keycloak:8443", StringComparison.OrdinalIgnoreCase))
                    {
                        allowedIssuers.Add(authority.Replace("keycloak:8443", "localhost:8443", StringComparison.OrdinalIgnoreCase));
                    }
                }

                if (isDevelopment && !allowedIssuers.Contains("https://localhost:8443/realms/sentinel"))
                {
                    allowedIssuers.Add("https://localhost:8443/realms/sentinel");
                }

                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuers = allowedIssuers,
                    ValidateAudience = true,
                    ValidAudience = audience,
                    ValidateLifetime = true,
                    ClockSkew = isDevelopment ? TimeSpan.FromSeconds(60) : TimeSpan.Zero,
                    ValidateIssuerSigningKey = true,
                    ValidAlgorithms = ["PS256", "ES256"]
                };

                // Support test public key when testing without Keycloak discovery (Acceptance Tests)
                if (isDevelopment && !string.IsNullOrWhiteSpace(testPublicKey))
                {
                    var ecdsa = ECDsa.Create();
                    ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(testPublicKey), out _);
                    var key = new ECDsaSecurityKey(ecdsa) { KeyId = "test-authority-key" };
                    options.TokenValidationParameters.IssuerSigningKey = key;
                    options.TokenValidationParameters.IssuerSigningKeys = [key];
                    options.Configuration = new OpenIdConnectConfiguration();
                }

                // Library-provided handlers: DPoP-scheme extraction, TokenValidationService (session blacklist +
                // jti single use), sanitized RFC 9457 401 challenge and JWKS kid-miss telemetry.
                options.Events = SentinelJwtBearerEvents.Create();
                var challenge = options.Events.OnChallenge;
                options.Events.OnChallenge = context =>
                {
                    TransferDependencyCircuit.RecordFailure(context.HttpContext, context.AuthenticateFailure,
                        discovery.ColdStartUnavailable);
                    return challenge(context);
                };
            });

        string[] clients =
        [
            "keycloak-admin", nameof(IUmaPermissionService), nameof(ITokenRefreshService),
            nameof(ITokenExchangeService), nameof(IIdentityRegistry), nameof(IUserProfileManager),
            nameof(IIdentityFederationProvider), nameof(IAuthRevocationService), nameof(KeycloakConfigurationManager)
        ];
        foreach (var name in clients)
            builder.Services.AddHttpClient(name).ConfigurePrimaryHttpMessageHandler(tls13HandlerFactory);

        return trustedCa;
    }
}
