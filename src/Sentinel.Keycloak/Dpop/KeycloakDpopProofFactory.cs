// Sentinel Security API - FAPI 2.0 Compliant

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sentinel.Keycloak.Dpop;

/// <summary>
///     Creates RFC 9449 DPoP proofs for the Sentinel runtime's own token-endpoint
///     calls (client_credentials, UMA ticket, token exchange, refresh).
///     Keycloak's realm client policy requires a DPoP proof on every token
///     request, so each outbound token call is signed with the configured client
///     proof key (PS256, the FAPI 2.0 baseline algorithm).
/// </summary>
public sealed class KeycloakDpopProofFactory : IDisposable
{
    private readonly TimeProvider _time;
    private readonly RSA _proofKey;

    public KeycloakDpopProofFactory(TimeProvider? timeProvider = null)
        : this(timeProvider, null) { }

    internal KeycloakDpopProofFactory(TimeProvider? timeProvider, string? keyPath)
    {
        _time = timeProvider ?? TimeProvider.System;
        if (keyPath is null)
        {
            _proofKey = RSA.Create(2048);
            return;
        }

        var bytes = File.ReadAllBytes(keyPath);
        try
        {
            _proofKey = RSA.Create();
            try
            {
                _proofKey.ImportPkcs8PrivateKey(bytes, out var consumed);
                if (consumed != bytes.Length || _proofKey.KeySize < 2048)
                {
                    throw new CryptographicException("Expected one RSA private key of at least 2048 bits.");
                }
            }
            catch
            {
                _proofKey.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public void Dispose() => _proofKey.Dispose();

    /// <summary>
    ///     Produces a DPoP proof JWT for <paramref name="httpMethod"/> at
    ///     <paramref name="htu"/> (RFC 9449 §2.1).
    /// </summary>
    /// <param name="httpMethod">HTTP method of the token request (POST).</param>
    /// <param name="htu">HTTP target URI of the token request.</param>
    /// <param name="accessToken">
    ///     When refreshing, the access token to stamp as the RFC 9449 <c>ath</c>
    ///     claim; otherwise <see langword="null"/>.
    /// </param>
    public string CreateProof(string httpMethod, string htu, string? accessToken = null) =>
        CreateProof(httpMethod, htu, accessToken, null);

    internal string CreateProof(string httpMethod, string htu, string? accessToken, string? nonce)
    {
        var parameters = _proofKey.ExportParameters(false);

        var header = JsonSerializer.Serialize(new DpopProofHeaderDto(
            "dpop+jwt",
            "PS256",
            new DpopProofJwkDto(
                "RSA",
                Base64Url(parameters.Modulus!),
                Base64Url(parameters.Exponent!),
                "PS256",
                "sig")), KeycloakJsonContext.Default.DpopProofHeaderDto);

        var payload = new Dictionary<string, object>
        {
            ["htm"] = httpMethod,
            ["htu"] = htu,
            ["jti"] = Guid.NewGuid().ToString(),
            ["iat"] = _time.GetUtcNow().ToUnixTimeSeconds()
        };
        if (nonce is not null) payload["nonce"] = nonce;
        if (accessToken is not null)
        {
            payload["ath"] = Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(accessToken)));
        }

        var payloadJson = JsonSerializer.Serialize(payload, KeycloakJsonContext.Default.DictionaryStringObject);

        var header64 = Base64Url(Encoding.UTF8.GetBytes(header));
        var payload64 = Base64Url(Encoding.UTF8.GetBytes(payloadJson));
        var signingInput = $"{header64}.{payload64}";

        var signature = _proofKey.SignData(
            Encoding.UTF8.GetBytes(signingInput),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);

        return $"{signingInput}.{Base64Url(signature)}";
    }

    private static string Base64Url(byte[] value) =>
        Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}