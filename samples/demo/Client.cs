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
if (args is ["--check-api"])
{
    using var health = await http.GetAsync(resource, ct);
    Environment.ExitCode = health.StatusCode == System.Net.HttpStatusCode.Unauthorized ? 0 : 1;
    return;
}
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
// Compare the old JWT validator and the new API without adding a fallback scheme.
using var legacy = await http.PostAsync(tokenUrl, new FormUrlEncodedContent(new Dictionary<string, string>
{
    ["client_id"] = "legacy", ["grant_type"] = "client_credentials",
    ["client_secret"] = File.ReadAllText("/client/secret")
}), ct);
legacy.EnsureSuccessStatusCode();
using var oldBody = JsonDocument.Parse(await legacy.Content.ReadAsStringAsync(ct));
var bearer = oldBody.RootElement.GetProperty("access_token").GetString()!;
var jwks = await http.GetStringAsync(issuer + "/protocol/openid-connect/certs", ct);
var validation = await new JsonWebTokenHandler().ValidateTokenAsync(bearer, new TokenValidationParameters
{
    ValidIssuer = issuer, ValidAudience = "api", ValidateIssuerSigningKey = true,
    IssuerSigningKeys = new JsonWebKeySet(jwks).GetSigningKeys(),
    ValidAlgorithms = new[] { "PS256" }, ClockSkew = TimeSpan.Zero
});
if (!validation.IsValid || validation.Claims.ContainsKey("cnf"))
    throw new InvalidOperationException("Expected an ordinary valid legacy access token.");
using var oldRequest = new HttpRequestMessage(HttpMethod.Get, resource);
oldRequest.Headers.Authorization = new("Bearer", bearer);
using var oldResponse = await http.SendAsync(oldRequest, ct);
if (oldResponse.StatusCode != System.Net.HttpStatusCode.Unauthorized)
    throw new InvalidOperationException("A legacy token reached the protected endpoint.");
Console.WriteLine("Verified legacy JWT validation and rejection on the DPoP route.");

using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var point = key.ExportParameters(false).Q;
string Proof() => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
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
tokenRequest.Headers.Add("DPoP", Proof());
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

// Simulate a user agent only for the isolated Keycloak test realm.
using var browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
const string callback = "https://client/callback";
var state = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
var challenge = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)));
var authorization = issuer + "/protocol/openid-connect/auth?response_type=code&client_id=browser" +
    $"&redirect_uri={Uri.EscapeDataString(callback)}&state={state}&code_challenge_method=S256&code_challenge={challenge}";
var html = await browser.GetStringAsync(authorization, ct);
var action = System.Text.RegularExpressions.Regex.Match(html, "<form[^>]*action=\"([^\"]+)\"",
    System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
var login = new Uri(System.Net.WebUtility.HtmlDecode(action.Groups[1].Value));
if (login.GetLeftPart(UriPartial.Authority) != "https://issuer:8443" ||
    !login.AbsolutePath.StartsWith("/realms/demo/login-actions/", StringComparison.Ordinal))
    throw new InvalidOperationException("Unexpected login destination.");
using var redirect = await browser.PostAsync(login, new FormUrlEncodedContent(new Dictionary<string, string>
{
    ["username"] = "demo", ["password"] = File.ReadAllText("/client/password")
}), ct);
var location = redirect.Headers.Location;
if (redirect.StatusCode != System.Net.HttpStatusCode.Found || location?.GetLeftPart(UriPartial.Path) != callback ||
    location.Fragment.Length != 0)
    throw new InvalidOperationException($"Unexpected authorization response {redirect.StatusCode}.");
var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query);
if (query["state"] != state || query["iss"] != issuer || query["code"].Count != 1)
    throw new InvalidOperationException("Invalid authorization response.");
var refresh = "";
foreach (var grant in new[] { "authorization_code", "refresh_token" })
{
    var form = new Dictionary<string, string> { ["grant_type"] = grant, ["client_id"] = "browser" };
    if (grant == "authorization_code")
    {
        form["code"] = query["code"].ToString();
        form["code_verifier"] = verifier;
        form["redirect_uri"] = callback;
    }
    else
    {
        form["refresh_token"] = refresh;
    }
    using var request = new HttpRequestMessage(HttpMethod.Post, tokenUrl);
    request.Headers.Add("DPoP", Proof());
    request.Content = new FormUrlEncodedContent(form);
    using var result = await http.SendAsync(request, ct);
    result.EnsureSuccessStatusCode();
    using var tokens = JsonDocument.Parse(await result.Content.ReadAsStringAsync(ct));
    if (!string.Equals(tokens.RootElement.GetProperty("token_type").GetString(), "DPoP", StringComparison.OrdinalIgnoreCase))
        throw new InvalidOperationException("Expected proof-bound token.");
    refresh = tokens.RootElement.GetProperty("refresh_token").GetString()!;
    var access = tokens.RootElement.GetProperty("access_token").GetString()!;
    using var call = await new DpopGet(resource, key).SendAsync(http, access, ct);
    call.EnsureSuccessStatusCode();
    if (await call.Content.ReadAsStringAsync(ct) != "protected")
        throw new InvalidOperationException("User endpoint contract changed.");
    Console.WriteLine($"Verified DPoP {grant} against the protected API.");
}
