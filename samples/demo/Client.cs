using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Samples;

using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
var ct = timeout.Token;
using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
const string issuer = "https://issuer:8443/realms/demo";
const string tokenUrl = issuer + "/protocol/openid-connect/token";
var resource = new Uri("https://api:8443/private");
while (true)
{
    try
    {
        using var discovery = await http.GetAsync(issuer + "/.well-known/openid-configuration", ct);
        if (discovery.IsSuccessStatusCode)
            break;
    }
    catch (HttpRequestException ex) when (ex.InnerException is System.Net.Sockets.SocketException) { }
    await Task.Delay(1000, ct);
}
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var point = key.ExportParameters(false).Q;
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
    Claims = new Dictionary<string, object>
    {
        ["htm"] = "POST", ["htu"] = tokenUrl, ["jti"] = Guid.NewGuid().ToString("N")
    }
});
using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, tokenUrl);
tokenRequest.Headers.Add("DPoP", proof);
tokenRequest.Content = new FormUrlEncodedContent(new Dictionary<string, string>
{
    ["client_id"] = "probe", ["grant_type"] = "client_credentials",
    ["client_secret"] = File.ReadAllText("/client/secret")
});
using var response = await http.SendAsync(tokenRequest, ct);
response.EnsureSuccessStatusCode();
using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
if (!string.Equals(body.RootElement.GetProperty("token_type").GetString(), "DPoP", StringComparison.OrdinalIgnoreCase))
    throw new InvalidOperationException("Expected a DPoP token.");
var token = body.RootElement.GetProperty("access_token").GetString()!;
using var plain = new HttpRequestMessage(HttpMethod.Get, resource);
plain.Headers.Authorization = new("Bearer", token);
using var rejected = await http.SendAsync(plain, ct);
if (rejected.StatusCode != System.Net.HttpStatusCode.Unauthorized)
    throw new InvalidOperationException($"Expected Bearer rejection, got {rejected.StatusCode}.");
using var accepted = await new DpopGet(resource, key).SendAsync(http, token, ct);
accepted.EnsureSuccessStatusCode();
if (await accepted.Content.ReadAsStringAsync(ct) != "protected")
    throw new InvalidOperationException("Unexpected API response.");
Console.WriteLine("Verified Keycloak DPoP token, Bearer rejection and protected API response.");
