using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Samples;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Sample.LocalDemo;

/// <summary>Acts as the client and as an attacker who has stolen the token, and prints what the API answers.</summary>
internal sealed class Walkthrough(
    Uri resource, string issuer, string audience, SecurityKey signer, X509Certificate2 certificate, ISessionBlacklistCache sessions)
{
    private bool _passed = true;

    public async Task<bool> RunAsync()
    {
        using var client = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, presented, _, _) => certificate.Equals(presented)
        });
        using var owner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var thief = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var token = Issue(owner, audience, "session-1");

        Console.WriteLine($"API: {resource}\n");

        using (var response = await client.GetAsync(resource))
            Report("no token", response, HttpStatusCode.Unauthorized);

        using (var request = new HttpRequestMessage(HttpMethod.Get, resource))
        {
            request.Headers.Authorization = new("Bearer", token);
            using var response = await client.SendAsync(request);
            Report("stolen token sent as Bearer", response, HttpStatusCode.Unauthorized);
        }

        using (var response = await new DpopGet(resource, thief).SendAsync(client, token, default))
            Report("stolen token, attacker's own key", response, HttpStatusCode.Unauthorized);

        var caller = new DpopGet(resource, owner);
        using (var response = await caller.SendAsync(client, token, default))
            Report("token with its owner's key", response, HttpStatusCode.OK);

        using var challenge = await client.SendAsync(caller.CreateRequest(token, null));
        using var fresh = caller.CreateRequest(token, challenge.Headers.GetValues("DPoP-Nonce").Single());
        using (var response = await client.SendAsync(fresh))
            Report("fresh proof", response, HttpStatusCode.OK);

        using (var replay = new HttpRequestMessage(HttpMethod.Get, resource))
        {
            replay.Headers.Authorization = fresh.Headers.Authorization;
            replay.Headers.Add("DPoP", fresh.Headers.GetValues("DPoP"));
            using var response = await client.SendAsync(replay);
            Report("the same proof sent again", response, HttpStatusCode.Unauthorized);
        }

        using (var response = await caller.SendAsync(client, Issue(owner, "another-api", "session-1"), default))
            Report("token issued for another API", response, HttpStatusCode.Unauthorized);

        await sessions.BlacklistSessionAsync("session-1", DateTimeOffset.UtcNow.AddHours(1));
        using (var response = await caller.SendAsync(client, token, default))
            Report("valid token after logout", response, HttpStatusCode.Unauthorized);

        Console.WriteLine(_passed ? "\nAll answers are as expected." : "\nAt least one answer is wrong.");
        return _passed;
    }

    private string Issue(ECDsa holder, string intendedAudience, string session) =>
        new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = intendedAudience,
            SigningCredentials = new SigningCredentials(signer, SecurityAlgorithms.EcdsaSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = "alice",
                ["sid"] = session,
                ["acr"] = "acr3",
                ["cnf"] = new Dictionary<string, string>
                {
                    ["jkt"] = Base64UrlEncoder.Encode(new ECDsaSecurityKey(holder).ComputeJwkThumbprint())
                }
            }
        });

    private void Report(string step, HttpResponseMessage response, HttpStatusCode expected)
    {
        var ok = response.StatusCode == expected;
        _passed &= ok;
        var reason = response.Headers.WwwAuthenticate.FirstOrDefault()?.ToString();
        Console.WriteLine($"{(ok ? "ok  " : "FAIL")} {(int)response.StatusCode}  {step,-34} {reason}".TrimEnd());
    }
}
