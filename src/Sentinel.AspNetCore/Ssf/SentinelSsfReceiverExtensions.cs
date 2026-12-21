using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Security.Abstractions.SSF;
using Sentinel.SSF;

namespace Sentinel.AspNetCore.Ssf;

public static class SentinelSsfReceiverExtensions
{
    /// <summary>
    ///     Registers a JWKS-backed <see cref="ISsfTokenValidator" /> for Security Event Tokens signed by
    ///     <paramref name="issuer" />. Signing keys come from the issuer's OIDC discovery document over HTTPS.
    ///     Pair with <c>AddSsfProcessing</c> and <c>AddSentinelHostBridges</c>, and set <c>Ssf:Enabled</c>.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="issuer">The SET issuer; must equal the token's <c>iss</c> and host the discovery document.</param>
    /// <param name="audience">The expected <c>aud</c> of incoming SETs.</param>
    /// <param name="backchannel">Optional hardened handler for discovery/JWKS calls (e.g. TLS 1.3 + custom CA).</param>
    public static IServiceCollection AddSentinelSsfTokenValidation(
        this IServiceCollection services,
        string issuer,
        string audience,
        HttpMessageHandler? backchannel = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(issuer);
        return services.AddSentinelSsfTokenValidation(new SsfTokenValidationOptions
        {
            Issuer = issuer.TrimEnd('/'),
            Audience = audience,
            Backchannel = backchannel
        });
    }

    /// <summary>
    ///     Registers the SET validator with explicit options. Use this overload for a transmitter that is not an
    ///     OpenID provider, or one that signs with RS256 as the CAEP Interoperability Profile requires.
    /// </summary>
    public static IServiceCollection AddSentinelSsfTokenValidation(
        this IServiceCollection services,
        SsfTokenValidationOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Issuer);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Audience);

        var metadataAddress = options.UseTransmitterMetadata
            ? SsfStreamClient.GetMetadataAddress(options.Issuer).AbsoluteUri
            : $"{options.Issuer.TrimEnd('/')}/.well-known/openid-configuration";
        services.TryAddSingleton<ISsfTokenValidator>(sp =>
        {
            var httpClient = options.Backchannel is null
                ? new HttpClient { Timeout = TimeSpan.FromSeconds(15) }
                : new HttpClient(options.Backchannel, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(15) };
            // Transmitter metadata names the issuer and jwks_uri with the same members as OpenID discovery.
            var configurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                metadataAddress,
                new OpenIdConnectConfigurationRetriever(),
                new HttpDocumentRetriever(httpClient) { RequireHttps = true });

            return new JwksSsfTokenValidator(
                options.Issuer,
                options.Audience,
                configurationManager,
                sp.GetRequiredService<ILogger<JwksSsfTokenValidator>>(),
                options.AllowRs256);
        });

        return services;
    }
}

/// <summary>Whose Security Event Tokens to accept, and how to find the signing keys.</summary>
public sealed class SsfTokenValidationOptions
{
    /// <summary>Gets the SET issuer; must equal the token's <c>iss</c>.</summary>
    public required string Issuer { get; init; }

    /// <summary>Gets the expected <c>aud</c> of incoming SETs.</summary>
    public required string Audience { get; init; }

    /// <summary>
    ///     Gets a value indicating whether to read the keys from the SSF transmitter metadata
    ///     (<c>/.well-known/ssf-configuration</c>) instead of the OpenID discovery document.
    /// </summary>
    public bool UseTransmitterMetadata { get; init; }

    /// <summary>
    ///     Gets a value indicating whether to accept RS256, with keys of at least 2048 bits, besides PS256 and ES256.
    ///     Off by default. The CAEP Interoperability Profile requires transmitters to sign with RS256. This affects
    ///     SETs only, never access tokens.
    /// </summary>
    public bool AllowRs256 { get; init; }

    /// <summary>Gets an optional hardened handler for metadata and JWKS calls.</summary>
    public HttpMessageHandler? Backchannel { get; init; }
}

/// <summary>
///     Validates a Security Event Token (RFC 8417): signature against the issuer's JWKS, exact issuer and
///     audience, PS256/ES256 (RS256 only when opted in), and an <c>events</c> object. Failure details are logged, never returned.
/// </summary>
internal sealed class JwksSsfTokenValidator(
    string issuer,
    string audience,
    IConfigurationManager<OpenIdConnectConfiguration> configurationManager,
    ILogger<JwksSsfTokenValidator> logger,
    bool allowRs256 = false) : ISsfTokenValidator
{
    private const string GenericFailure = "SET signature or claims validation failed.";
    private static readonly JsonWebTokenHandler TokenHandler = new();
    private readonly string[] _allowedAlgorithms = allowRs256 ? ["PS256", "ES256", "RS256"] : ["PS256", "ES256"];

    public async Task<SsfValidationResult> ValidateAsync(string setToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(setToken) || !TokenHandler.CanReadToken(setToken))
        {
            return SsfValidationResult.Fail("SET token format is invalid.");
        }

        try
        {
            var oidcConfig = await configurationManager.GetConfigurationAsync(cancellationToken);
            if (!string.IsNullOrEmpty(oidcConfig.Issuer) && oidcConfig.Issuer.TrimEnd('/') != issuer.TrimEnd('/'))
            {
                logger.LogError("The transmitter metadata names a different issuer than the one configured.");
                return SsfValidationResult.Fail(GenericFailure, SsfErrorCodes.InvalidIssuer);
            }

            var parameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = issuer,
                ValidateAudience = true,
                ValidAudience = audience,
                // RFC 8417: a SET need not carry exp; freshness is bounded by the processor's iat age check.
                // nosemgrep: csharp.lang.security.ad.jwt-tokenvalidationparameters-no-expiry-validation.jwt-tokenvalidationparameters-no-expiry-validation
                ValidateLifetime = false,
                // nosemgrep: csharp.lang.security.ad.jwt-tokenvalidationparameters-no-expiry-validation.jwt-tokenvalidationparameters-no-expiry-validation
                RequireExpirationTime = false,
                RequireSignedTokens = true,
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = oidcConfig.SigningKeys.Where(IsStrongEnough),
                ValidAlgorithms = _allowedAlgorithms,
                // SSF 1.0 / RFC 8417 section 2.3: SETs are explicitly typed. Requiring the type keeps other JWTs
                // from the same issuer and audience (logout tokens, ID tokens) from being processed as SETs.
                ValidTypes = ["secevent+jwt", "application/secevent+jwt"]
            };

            var result = await TokenHandler.ValidateTokenAsync(setToken, parameters);
            if (!result.IsValid)
            {
                if (result.Exception is SecurityTokenSignatureKeyNotFoundException)
                {
                    configurationManager.RequestRefresh();
                }

                logger.LogWarning(result.Exception, "SET validation failed.");
                return SsfValidationResult.Fail(GenericFailure, GetErrorCode(result.Exception));
            }

            var jwt = (JsonWebToken)result.SecurityToken;
            if (!jwt.TryGetPayloadValue<JsonElement>("events", out var eventsElement)
                || eventsElement.ValueKind != JsonValueKind.Object)
            {
                return SsfValidationResult.Fail("SET token does not contain a valid events payload.");
            }

            if (!jwt.TryGetPayloadValue<long>("iat", out var issuedAt))
            {
                return SsfValidationResult.Fail("SET token is missing iat.");
            }

            var events = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var property in eventsElement.EnumerateObject())
            {
                events[property.Name] = property.Value.Clone();
            }

            if (!jwt.TryGetPayloadValue<string>("jti", out var jti) || string.IsNullOrWhiteSpace(jti))
            {
                return SsfValidationResult.Fail("SET token is missing jti.");
            }

            JsonElement? subjectId = null;
            if (jwt.TryGetClaim("sub_id", out _))
            {
                if (!jwt.TryGetPayloadValue<JsonElement>("sub_id", out var subjectIdElement)
                    || subjectIdElement.ValueKind != JsonValueKind.Object)
                {
                    return SsfValidationResult.Fail("SET sub_id is not an object.");
                }

                subjectId = subjectIdElement.Clone();
            }

            return SsfValidationResult.Success(new SsfEventToken(
                jwt.Issuer,
                issuedAt,
                jti,
                audience,
                jwt.TryGetPayloadValue<string>("sub", out var subject) ? subject : null,
                events)
            {
                SubjectId = subjectId
            });
        }
        catch (Exception ex) when (ex is SecurityTokenException or JsonException or CryptographicException
                                       or InvalidOperationException or HttpRequestException)
        {
            logger.LogWarning(ex, "SET validation failed.");
            return SsfValidationResult.Fail(GenericFailure);
        }
    }

    private static bool IsStrongEnough(SecurityKey key) =>
        key is not (RsaSecurityKey or JsonWebKey { Kty: JsonWebAlgorithmsKeyTypes.RSA } or X509SecurityKey)
        || key.KeySize >= 2048;

    private static string GetErrorCode(Exception? exception) => exception switch
    {
        SecurityTokenInvalidIssuerException => SsfErrorCodes.InvalidIssuer,
        SecurityTokenInvalidAudienceException => SsfErrorCodes.InvalidAudience,
        SecurityTokenInvalidSignatureException => SsfErrorCodes.InvalidKey,
        _ => SsfErrorCodes.InvalidRequest
    };
}
