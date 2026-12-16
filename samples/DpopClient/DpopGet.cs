using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Sentinel.Samples;

/// <summary>One HTTPS resource and one token-bound P-256 key. Serialize calls per key.</summary>
public sealed class DpopGet(Uri resource, ECDsa key)
{
    private string? _nonce;

    public async Task<HttpResponseMessage> SendAsync(HttpClient client, string token, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            using var request = CreateRequest(token, _nonce);
            var response = await client.SendAsync(request, cancellationToken);
            if (!response.Headers.TryGetValues("DPoP-Nonce", out var values))
                return response;

            var nonces = values.Take(2).ToArray();
            if (nonces.Length != 1 || nonces[0].Length is 0 or > 512)
                return response;

            _nonce = nonces[0];
            if (attempt != 0 || response.StatusCode != HttpStatusCode.Unauthorized ||
                !response.Headers.WwwAuthenticate.Any(h =>
                    h.Scheme.Equals("DPoP", StringComparison.OrdinalIgnoreCase) &&
                    h.Parameter?.Contains("error=\"use_dpop_nonce\"", StringComparison.Ordinal) == true))
                return response;

            response.Dispose();
        }
    }

    internal HttpRequestMessage CreateRequest(string token, string? nonce)
    {
        if (!resource.IsAbsoluteUri || resource.Scheme != Uri.UriSchemeHttps || resource.UserInfo.Length != 0)
            throw new ArgumentException("Expected an absolute HTTPS resource without credentials.");

        var point = key.ExportParameters(false).Q;
        var claims = new Dictionary<string, object>
        {
            ["htm"] = "GET",
            ["htu"] = resource.GetLeftPart(UriPartial.Path),
            ["ath"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(token))),
            ["jti"] = Guid.NewGuid().ToString("N")
        };
        if (nonce is not null)
            claims["nonce"] = nonce;

        var proof = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            TokenType = "dpop+jwt",
            SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(key), "ES256"),
            AdditionalHeaderClaims = new Dictionary<string, object>
            {
                ["jwk"] = new Dictionary<string, string>
                {
                    ["kty"] = "EC", ["crv"] = "P-256",
                    ["x"] = Base64UrlEncoder.Encode(point.X), ["y"] = Base64UrlEncoder.Encode(point.Y)
                }
            },
            Claims = claims
        });
        var request = new HttpRequestMessage(HttpMethod.Get, resource);
        request.Headers.Authorization = new("DPoP", token);
        request.Headers.Add("DPoP", proof);
        return request;
    }
}
