using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Samples;

// One scenario: an administrator ends one of a user's two sessions, and only that session stops working.
const string realm = "https://issuer:8443/realms/demo";
const string admin = "https://issuer:8443/admin/realms/demo";
string[] replicas = ["api1", "api2", "api3"];
using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
var ct = timeout.Token;
using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(10) };
var password = File.ReadAllText("/client/password");

await WaitAsync(realm + "/.well-known/openid-configuration", HttpStatusCode.OK);
foreach (var replica in replicas)
    await WaitAsync($"https://{replica}:8443/private", HttpStatusCode.Unauthorized);

var adminToken = await TokenAsync(new()
{
    ["grant_type"] = "client_credentials", ["client_id"] = "admin", ["client_secret"] = File.ReadAllText("/client/secret")
}, null);

// The two Keycloak settings this scenario depends on. Read them from Keycloak, so the output shows what is in effect.
var client = (await AdminGetAsync("/clients?clientId=browser"))[0];
var attributes = client.GetProperty("attributes");
var sessionRequired = attributes.GetProperty("backchannel.logout.session.required").GetString();
Console.WriteLine($"""

    Keycloak client "browser" (the client that signs the user in)
      Backchannel logout URL:              {attributes.GetProperty("backchannel.logout.url").GetString()}
      Backchannel logout session required: {(sessionRequired == "true" ? "On" : "Off")}
    API
      Sentinel:Audience (access tokens):        api
      Sentinel:Logout:Audience (logout tokens): browser

    Two limits to copy into your own setup:
      1. "Session required" must be On. When it is Off, ending one session ends all of that user's sessions.
         When it is On, end sessions one by one: Keycloak's "Logout user" button leaves a second session working.
      2. Keycloak addresses the logout token to the client that signed the user in ("browser"), not to the API.
         If that client ID differs from Sentinel:Audience, set Sentinel:Logout:Audience to it.

    """);
if (sessionRequired != "true")
    return Fail("\"Backchannel logout session required\" is Off.");

var a1 = await LoginAsync("alice");
var a2 = await LoginAsync("alice");
var b = await LoginAsync("bob");
(string Name, Session Session)[] sessions = [("A1", a1), ("A2", a2), ("B ", b)];
if (a1.Claim("sid") == a2.Claim("sid"))
    return Fail("Alice's two logins share one session.");

Console.WriteLine("Signed in: alice twice (sessions A1 and A2, like two devices) and bob once (B).");
var before = await TableAsync("Before");
if (before.Values.Any(row => row.Any(status => status != 200)))
    return Fail("Every session should get 200 on every replica before the logout.");

var users = await AdminGetAsync("/users?username=alice&exact=true");
var listed = await AdminGetAsync($"/users/{users[0].GetProperty("id").GetString()}/sessions");
if (!listed.EnumerateArray().Any(s => s.GetProperty("id").GetString() == a1.Claim("sid")))
    return Fail("Keycloak does not list A1.");

using (var delete = new HttpRequestMessage(HttpMethod.Delete, $"{admin}/sessions/{a1.Claim("sid")}"))
{
    delete.Headers.Authorization = new("Bearer", adminToken);
    using var done = await http.SendAsync(delete, ct);
    done.EnsureSuccessStatusCode();
}

Console.WriteLine("\nThe administrator ended session A1.");
// Keycloak may answer the administrator before the logout token is delivered, so wait for the first refusals.
var deadline = DateTime.UtcNow.AddSeconds(10);
foreach (var replica in replicas)
    while (await GetAsync(a1, replica) != 401 && DateTime.UtcNow < deadline)
        await Task.Delay(100, ct);

var after = await TableAsync("After");
var secondsLeft = long.Parse(a1.Claim("exp")) - DateTimeOffset.UtcNow.ToUnixTimeSeconds();
Console.WriteLine($"\nA1's access token is still unexpired for {secondsLeft} seconds. Only the revocation refuses it.");
if (after["A1"].Any(s => s != 401) || after["A2"].Any(s => s != 200) || after["B "].Any(s => s != 200) || secondsLeft <= 0)
    return Fail("Expected A1 = 401 and A2, B = 200 on every replica.");

Console.WriteLine("\nPASS: ending one session stopped that session on all three replicas and nothing else.");
return 0;

int Fail(string reason)
{
    Console.WriteLine("\nFAIL: " + reason);
    return 1;
}

async Task<Dictionary<string, int[]>> TableAsync(string title)
{
    var rows = new Dictionary<string, int[]>();
    Console.WriteLine($"\n{title,-8}{string.Join("", replicas.Select(r => $"{r,6}"))}");
    foreach (var (name, session) in sessions)
    {
        var statuses = new List<int>();
        foreach (var replica in replicas)
            statuses.Add(await GetAsync(session, replica));
        rows[name] = [.. statuses];
        Console.WriteLine($"  {name,-6}{string.Join("", statuses.Select(s => $"{s,6}"))}");
    }
    return rows;
}

// A new proof for every request. DpopGet repeats a request once when the server asks for a new nonce.
async Task<int> GetAsync(Session session, string replica)
{
    var resource = new DpopGet(new Uri($"https://{replica}:8443/private"), session.Key);
    using var response = await resource.SendAsync(http, session.Token, ct);
    // A repeated nonce challenge says nothing about the session, so it must not count as a refusal.
    return response.Headers.WwwAuthenticate.ToString().Contains("use_dpop_nonce", StringComparison.Ordinal)
        ? 0
        : (int)response.StatusCode;
}

async Task WaitAsync(string url, HttpStatusCode expected)
{
    while (true)
    {
        try
        {
            using var response = await http.GetAsync(url, ct);
            if (response.StatusCode == expected)
                return;
        }
        catch (HttpRequestException) { }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { }
        await Task.Delay(1000, ct);
    }
}

async Task<JsonElement> AdminGetAsync(string path)
{
    using var request = new HttpRequestMessage(HttpMethod.Get, admin + path);
    request.Headers.Authorization = new("Bearer", adminToken);
    using var response = await http.SendAsync(request, ct);
    response.EnsureSuccessStatusCode();
    using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
    return document.RootElement.Clone();
}

async Task<string> TokenAsync(Dictionary<string, string> form, string? proof)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, realm + "/protocol/openid-connect/token")
    {
        Content = new FormUrlEncodedContent(form)
    };
    if (proof is not null)
        request.Headers.Add("DPoP", proof);
    using var response = await http.SendAsync(request, ct);
    response.EnsureSuccessStatusCode();
    using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
    return body.RootElement.GetProperty("access_token").GetString()!;
}

// A synthetic user agent: authorization code flow with PKCE, and a token bound to a new key.
async Task<Session> LoginAsync(string username)
{
    var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    using var browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
    const string callback = "https://client/callback";
    var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
    var challenge = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
    var page = await browser.GetStringAsync($"{realm}/protocol/openid-connect/auth?response_type=code&client_id=browser" +
        $"&redirect_uri={Uri.EscapeDataString(callback)}&state={Guid.NewGuid():N}&code_challenge_method=S256&code_challenge={challenge}", ct);
    var form = System.Text.RegularExpressions.Regex.Match(page, "<form[^>]*action=\"([^\"]+)\"",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
    var login = new Uri(WebUtility.HtmlDecode(form.Groups[1].Value));
    if (login.GetLeftPart(UriPartial.Authority) != "https://issuer:8443")
        throw new InvalidOperationException("Unexpected login destination.");
    using var redirect = await browser.PostAsync(login, new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["username"] = username, ["password"] = password
    }), ct);
    var location = redirect.Headers.Location;
    if (redirect.StatusCode != HttpStatusCode.Found || location?.GetLeftPart(UriPartial.Path) != callback)
        throw new InvalidOperationException($"Login failed for {username}: {redirect.StatusCode}.");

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
            ["htm"] = "POST", ["htu"] = realm + "/protocol/openid-connect/token", ["jti"] = Guid.NewGuid().ToString("N")
        }
    });
    var token = await TokenAsync(new()
    {
        ["grant_type"] = "authorization_code", ["client_id"] = "browser",
        ["code"] = QueryHelpers.ParseQuery(location.Query)["code"].ToString(),
        ["code_verifier"] = verifier, ["redirect_uri"] = callback
    }, proof);
    return new Session(key, token);
}

sealed record Session(ECDsa Key, string Token)
{
    public string Claim(string name) => new JsonWebToken(Token).GetClaim(name).Value;
}
