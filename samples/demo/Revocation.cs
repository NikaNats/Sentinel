using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Samples;

// Measures how fast a logout at Keycloak reaches every API replica, and what happens when parts of the system
// are down. Disposable realm and synthetic users only. Every request carries a fresh DPoP proof.
const string issuer = "https://issuer:8443/realms/demo";
const string tokenUrl = issuer + "/protocol/openid-connect/token";
string[] replicas = ["api1", "api2", "api3"];
var mode = args.Length > 0 ? args[0] : "trials";
using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(40));
var ct = timeout.Token;
var password = File.ReadAllText("/client/password");
using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(30) };
var json = new JsonSerializerOptions { WriteIndented = true };
var nonceRetries = 0L;
Directory.CreateDirectory("/out");

await WaitForStackAsync();
switch (mode)
{
    case "trials":
        // single: the admin ends one session by id, session-specific tokens (the case of the V2 plan).
        // all-sid: the admin logs the user out everywhere, session-specific tokens.
        // all-subject: the admin logs the user out everywhere, tokens that name only the user.
        var profile = args.Length > 2 ? args[2] : "single";
        await SetSessionRequiredAsync(profile != "all-subject");
        await TrialsAsync(args.Length > 1 ? int.Parse(args[1]) : 100, profile);
        break;
    case "prepare":
        await PrepareAsync(args.Length > 1 ? args[1] : "prepare");
        break;
    case "probe":
        await ProbeAsync(args[1]);
        break;
    case "poll-recovery":
        await PollRecoveryAsync(args.Length > 1 ? args[1] : "redis-recovery");
        break;
    case "receiver-prepare":
        await ReceiverPrepareAsync();
        break;
    case "receiver-logout":
        await ReceiverLogoutAsync();
        break;
    default:
        throw new ArgumentException($"Unknown mode {mode}.");
}

return;

async Task WaitForStackAsync()
{
    while (true)
    {
        try
        {
            using var discovery = await http.GetAsync(issuer + "/.well-known/openid-configuration", ct);
            if (discovery.IsSuccessStatusCode)
                break;
        }
        catch (HttpRequestException) { }
        await Task.Delay(1000, ct);
    }
    // In the receiver outage the first replica is stopped on purpose, so do not wait for it.
    foreach (var replica in mode == "receiver-logout" ? replicas[1..] : replicas)
    {
        while (true)
        {
            try
            {
                using var response = await http.GetAsync($"https://{replica}:8443/private", ct);
                if (response.StatusCode == HttpStatusCode.Unauthorized)
                    break;
            }
            catch (HttpRequestException) { }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested) { }
            await Task.Delay(1000, ct);
        }
    }
}

string Proof(ECDsa key)
{
    var point = key.ExportParameters(false).Q;
    return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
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
}

// A synthetic user agent for the disposable realm: authorization code flow with PKCE, token bound to a new key.
async Task<Session> LoginAsync(string username)
{
    var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    using var browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
    const string callback = "https://client/callback";
    var state = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
    var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
    var challenge = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
    var authorization = issuer + "/protocol/openid-connect/auth?response_type=code&client_id=browser" +
        $"&redirect_uri={Uri.EscapeDataString(callback)}&state={state}&code_challenge_method=S256&code_challenge={challenge}";
    var html = await browser.GetStringAsync(authorization, ct);
    var action = System.Text.RegularExpressions.Regex.Match(html, "<form[^>]*action=\"([^\"]+)\"",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
    var login = new Uri(WebUtility.HtmlDecode(action.Groups[1].Value));
    if (login.GetLeftPart(UriPartial.Authority) != "https://issuer:8443")
        throw new InvalidOperationException("Unexpected login destination.");
    using var redirect = await browser.PostAsync(login, new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["username"] = username, ["password"] = password
    }), ct);
    var location = redirect.Headers.Location;
    if (redirect.StatusCode != HttpStatusCode.Found || location?.GetLeftPart(UriPartial.Path) != callback)
        throw new InvalidOperationException($"Unexpected authorization response {redirect.StatusCode} for {username}.");
    var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query);
    using var request = new HttpRequestMessage(HttpMethod.Post, tokenUrl);
    request.Headers.Add("DPoP", Proof(key));
    request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["grant_type"] = "authorization_code", ["client_id"] = "browser", ["code"] = query["code"].ToString(),
        ["code_verifier"] = verifier, ["redirect_uri"] = callback
    });
    using var result = await http.SendAsync(request, ct);
    result.EnsureSuccessStatusCode();
    using var tokens = JsonDocument.Parse(await result.Content.ReadAsStringAsync(ct));
    return new Session(username, key, tokens.RootElement.GetProperty("access_token").GetString()!);
}

async Task<(HttpStatusCode Status, string Challenge)> GetAsync(Session session, string replica)
{
    try
    {
        var client = session.Clients.TryGetValue(replica, out var existing)
            ? existing
            : session.Clients[replica] = new DpopGet(new Uri($"https://{replica}:8443/private"), session.Key);
        // Every replica asks for a nonce from one shared store, so concurrent first requests can invalidate each
        // other's nonce. A nonce challenge says nothing about the session: ask again with the new nonce.
        for (var attempt = 0; ; attempt++)
        {
            using var response = await client.SendAsync(http, session.Token, ct);
            var challenge = response.Headers.WwwAuthenticate.ToString();
            if (response.StatusCode == HttpStatusCode.Unauthorized && challenge.Contains("use_dpop_nonce", StringComparison.Ordinal))
            {
                if (attempt >= 8)
                    return (0, "nonce challenge unresolved");

                Interlocked.Increment(ref nonceRetries);
                await Task.Delay(20, ct);
                continue;
            }

            return (response.StatusCode, challenge);
        }
    }
    catch (HttpRequestException)
    {
        return (0, "connection failed");
    }
    catch (TaskCanceledException) when (!ct.IsCancellationRequested)
    {
        return (0, "timeout");
    }
}

// One request after another: the replicas share one nonce slot per proof key, so a key is used serially.
async Task<int[]> StatusesAsync(Session session)
{
    var statuses = new List<int>();
    foreach (var replica in replicas)
        statuses.Add((int)(await GetAsync(session, replica)).Status);
    return statuses.ToArray();
}

async Task<string[]> SessionIdsAsync(string username)
{
    var (bearer, id) = await AdminUserAsync(username);
    using var list = new HttpRequestMessage(HttpMethod.Get, $"https://issuer:8443/admin/realms/demo/users/{id}/sessions");
    list.Headers.Authorization = new("Bearer", bearer);
    using var response = await http.SendAsync(list, ct);
    response.EnsureSuccessStatusCode();
    using var sessions = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
    return sessions.RootElement.EnumerateArray().Select(e => e.GetProperty("id").GetString()!).ToArray();
}

async Task<(string Bearer, string? Id)> AdminUserAsync(string username)
{
    using var tokenResponse = await http.PostAsync(tokenUrl, new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["grant_type"] = "client_credentials", ["client_id"] = "admin",
        ["client_secret"] = File.ReadAllText("/client/secret")
    }), ct);
    tokenResponse.EnsureSuccessStatusCode();
    using var tokenBody = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync(ct));
    var bearer = tokenBody.RootElement.GetProperty("access_token").GetString()!;
    using var find = new HttpRequestMessage(HttpMethod.Get, $"https://issuer:8443/admin/realms/demo/users?username={username}&exact=true");
    find.Headers.Authorization = new("Bearer", bearer);
    using var found = await http.SendAsync(find, ct);
    found.EnsureSuccessStatusCode();
    using var users = JsonDocument.Parse(await found.Content.ReadAsStringAsync(ct));
    return (bearer, users.RootElement[0].GetProperty("id").GetString());
}

async Task<HttpStatusCode> AdminLogoutAsync(string username, (string Bearer, string? Id)? prepared = null)
{
    var (bearer, id) = prepared ?? await AdminUserAsync(username);
    using var logout = new HttpRequestMessage(HttpMethod.Post, $"https://issuer:8443/admin/realms/demo/users/{id}/logout");
    logout.Headers.Authorization = new("Bearer", bearer);
    using var done = await http.SendAsync(logout, ct);
    return done.StatusCode;
}

async Task<HttpStatusCode> AdminEndSessionAsync(string sessionId, (string Bearer, string? Id)? prepared = null)
{
    var (bearer, _) = prepared ?? await AdminUserAsync("alice");
    using var delete = new HttpRequestMessage(HttpMethod.Delete, $"https://issuer:8443/admin/realms/demo/sessions/{sessionId}");
    delete.Headers.Authorization = new("Bearer", bearer);
    using var done = await http.SendAsync(delete, ct);
    return done.StatusCode;
}

async Task SetSessionRequiredAsync(bool required)
{
    var (bearer, _) = await AdminUserAsync("alice");
    using var find = new HttpRequestMessage(HttpMethod.Get, "https://issuer:8443/admin/realms/demo/clients?clientId=browser");
    find.Headers.Authorization = new("Bearer", bearer);
    using var found = await http.SendAsync(find, ct);
    found.EnsureSuccessStatusCode();
    var clients = System.Text.Json.Nodes.JsonNode.Parse(await found.Content.ReadAsStringAsync(ct))!.AsArray();
    var client = clients[0]!.AsObject();
    client["attributes"]!["backchannel.logout.session.required"] = required ? "true" : "false";
    using var update = new HttpRequestMessage(HttpMethod.Put, $"https://issuer:8443/admin/realms/demo/clients/{client["id"]}")
    {
        Content = new StringContent(client.ToJsonString(), Encoding.UTF8, "application/json")
    };
    update.Headers.Authorization = new("Bearer", bearer);
    using var done = await http.SendAsync(update, ct);
    done.EnsureSuccessStatusCode();
    Console.WriteLine($"Profile: back-channel logout session required = {required}");
}

async Task TrialsAsync(int count, string profile)
{
    var bob = await LoginAsync("bob");
    var trials = new List<Trial>();
    for (var n = 1; n <= count; n++)
    {
        try
        {
            var retriesBefore = Interlocked.Read(ref nonceRetries);
            if (profile == "single")
            {
                // Exactly one session of alice: end whatever the previous trial left and wait until it is gone.
                await AdminLogoutAsync("alice");
                for (var wait = 0; wait < 50 && (await SessionIdsAsync("alice")).Length > 0; wait++)
                    await Task.Delay(100, ct);
                await Task.Delay(300, ct);
            }

            var alice = await LoginAsync("alice");
            var initial = (await StatusesAsync(alice)).All(s => s == 200) && (await StatusesAsync(bob)).All(s => s == 200);
            var acknowledged = false;
            var admin = await AdminUserAsync("alice");
            var sessionIds = await SessionIdsAsync("alice");
            var tokenSid = new JsonWebToken(alice.Token).TryGetPayloadValue("sid", out string? sidClaim) ? sidClaim![..8] : "none";
            var clock = Stopwatch.StartNew();
            var poll = PollAsync(alice, clock, () => Volatile.Read(ref acknowledged));
            var logoutStatus = profile == "single"
                ? await AdminEndSessionAsync(sessionIds[0], admin)
                : await AdminLogoutAsync("alice", admin);
            var adminMs = clock.Elapsed.TotalMilliseconds;
            Volatile.Write(ref acknowledged, true);
            var observed = await poll;
            var bobOk = (await StatusesAsync(bob)).All(s => s == 200);
            // Token times have a resolution of one second, and a logout revokes every token issued up to and
            // including the logout second. A login in that same second would be revoked too, so wait it out.
            await Task.Delay(1100, ct);
            var relogin = await LoginAsync("alice");
            var reloginOk = (await StatusesAsync(relogin)).All(s => s == 200);
            Console.WriteLine($"trial {n}: sessions=[{string.Join(",", sessionIds.Select(i => i[..8]))}] token_sid={tokenSid} initial={initial} admin={(int)logoutStatus} revoked_ms=[{string.Join(", ", observed.Select(o => o.Ms?.ToString("F0") ?? "none"))}] ok_after_ack={observed.Sum(o => o.OkAfterAck)} bob={bobOk} relogin={reloginOk}");
            trials.Add(new Trial(n, initial, (int)logoutStatus, adminMs, observed.Select(o => o.Ms).ToArray(),
                observed.Select(o => o.OkAfterAck).ToArray(), observed.Select(o => o.Challenge).FirstOrDefault(c => c is not null),
                bobOk, reloginOk, null, Interlocked.Read(ref nonceRetries) - retriesBefore));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.WriteLine($"trial {n}: {ex.GetType().Name}: {ex.Message}");
            trials.Add(new Trial(n, false, 0, 0, [], [], null, false, false, ex.GetType().Name + ": " + ex.Message, 0));
        }
    }

    var failed = trials.Where(t => t.Error is not null || !t.InitialOk || t.AdminStatus is not (200 or 204) ||
        t.RevokedMs.Length != replicas.Length || t.RevokedMs.Any(m => m is null) || !t.BobOk || !t.ReloginOk).ToList();
    var all = trials.SelectMany(t => t.RevokedMs).Where(m => m is not null).Select(m => m!.Value).Order().ToArray();
    var slowest = trials.Where(t => t.RevokedMs.Length == replicas.Length && t.RevokedMs.All(m => m is not null))
        .Select(t => t.RevokedMs.Max()!.Value).Order().ToArray();
    double Percentile(double[] values, double p) => values.Length == 0 ? double.NaN : values[(int)Math.Min(values.Length - 1, Math.Ceiling(p * values.Length) - 1)];
    var summary = new
    {
        Trials = trials.Count,
        Failed = failed.Count,
        // Requests that started after Keycloak's admin call returned and were still accepted. The admin call can
        // return before the logout token has been delivered, so this is not a count of requests accepted after the
        // receiver stored the revocation.
        OkAfterAdminCallReturned = trials.Sum(t => t.OkAfterAck.Sum()),
        // Requests answered with use_dpop_nonce and sent again. The nonce store keeps one single-use nonce per
        // proof key, so parallel first requests with one key to several replicas take turns.
        NonceRetries = Interlocked.Read(ref nonceRetries),
        PerReplicaMs = new { P50 = Percentile(all, .5), P95 = Percentile(all, .95), Max = all.Length == 0 ? double.NaN : all[^1] },
        AllReplicasMs = new { P50 = Percentile(slowest, .5), P95 = Percentile(slowest, .95), Max = slowest.Length == 0 ? double.NaN : slowest[^1] },
        Challenge = trials.Select(t => t.Challenge).FirstOrDefault(c => c is not null),
        Notes = "Times run from just before the admin logout request. Trials that failed stay in the list."
    };
    await File.WriteAllTextAsync($"/out/results-{profile}.json", JsonSerializer.Serialize(new { summary = new { Profile = profile, summary }, trials }, json), ct);
    Console.WriteLine(JsonSerializer.Serialize(summary, json));
    Environment.ExitCode = failed.Count == 0 ? 0 : 1;
}

// Asks every replica in turn until each has refused the session. A refusal that is only a nonce challenge does not count.
async Task<(double? Ms, int OkAfterAck, string? Challenge)[]> PollAsync(Session session, Stopwatch clock, Func<bool> acknowledged)
{
    var result = replicas.Select(_ => ((double?)null, 0, (string?)null)).ToArray();
    while (clock.Elapsed < TimeSpan.FromSeconds(10) && result.Any(r => r.Item1 is null))
    {
        for (var i = 0; i < replicas.Length; i++)
        {
            if (result[i].Item1 is not null)
                continue;

            var after = acknowledged();
            var (status, challenge) = await GetAsync(session, replicas[i]);
            if (status == HttpStatusCode.Unauthorized)
                result[i] = (clock.Elapsed.TotalMilliseconds, result[i].Item2, challenge);
            else if (status == HttpStatusCode.OK && after)
                result[i] = (null, result[i].Item2 + 1, null);
        }

        await Task.Delay(5, ct);
    }

    return result;
}

async Task SaveStateAsync(params Session[] sessions) =>
    await File.WriteAllTextAsync("/out/state.json", JsonSerializer.Serialize(
        sessions.Select(s => new SavedSession(s.User, Convert.ToBase64String(s.Key.ExportPkcs8PrivateKey()), s.Token))), ct);

async Task<Dictionary<string, Session>> LoadStateAsync()
{
    var saved = JsonSerializer.Deserialize<SavedSession[]>(await File.ReadAllTextAsync("/out/state.json", ct))!;
    return saved.ToDictionary(s => s.User, s =>
    {
        var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(Convert.FromBase64String(s.Key), out _);
        return new Session(s.User, key, s.Token);
    });
}

async Task AppendAsync(string name, object value)
{
    await File.WriteAllTextAsync($"/out/{name}.json", JsonSerializer.Serialize(value, json), ct);
    Console.WriteLine($"{name}: {JsonSerializer.Serialize(value)}");
}

// alice is logged out at Keycloak while every component is up; bob is untouched.
async Task PrepareAsync(string label)
{
    var alice = await LoginAsync("alice");
    var bob = await LoginAsync("bob");
    var before = new { Alice = await StatusesAsync(alice), Bob = await StatusesAsync(bob) };
    var logout = await AdminLogoutAsync("alice");
    var clock = Stopwatch.StartNew();
    int[] after;
    do
    {
        after = await StatusesAsync(alice);
        await Task.Delay(50, ct);
    } while (after.Any(s => s != 401) && clock.Elapsed < TimeSpan.FromSeconds(10));
    await SaveStateAsync(alice, bob);
    await AppendAsync($"outage-{label}", new { before, AdminStatus = (int)logout, AliceAfter = after });
}

async Task ProbeAsync(string label)
{
    var state = await LoadStateAsync();
    await AppendAsync($"outage-{label}", new
    {
        Alice = await StatusesAsync(state["alice"]),
        Bob = state.TryGetValue("bob", out var bob) ? await StatusesAsync(bob) : null
    });
}

async Task PollRecoveryAsync(string label)
{
    var state = await LoadStateAsync();
    var clock = Stopwatch.StartNew();
    double? recoveredMs = null;
    while (clock.Elapsed < TimeSpan.FromSeconds(90))
    {
        if ((await StatusesAsync(state["bob"])).All(s => s == 200))
        {
            recoveredMs = clock.Elapsed.TotalMilliseconds;
            break;
        }
        await Task.Delay(250, ct);
    }
    var alice = await StatusesAsync(state["alice"]);
    await AppendAsync($"outage-{label}", new
    {
        BobAcceptedAgainAfterMs = recoveredMs,
        AliceAfterRedisRestart = alice,
        AliceStillRevoked = alice.All(s => s == 401)
    });
}

async Task ReceiverPrepareAsync()
{
    var alice = await LoginAsync("alice");
    var statuses = await StatusesAsync(alice);
    await SaveStateAsync(alice);
    await AppendAsync("outage-receiver-prepare", new { Alice = statuses });
}

// The Keycloak client delivers back-channel logout to api1 only. With api1 stopped the delivery fails.
async Task ReceiverLogoutAsync()
{
    var state = await LoadStateAsync();
    var alice = state["alice"];
    var logout = await AdminLogoutAsync("alice");
    var clock = Stopwatch.StartNew();
    var seen = new List<object>();
    var revoked = false;
    while (clock.Elapsed < TimeSpan.FromSeconds(15))
    {
        var statuses = new[] { (int)(await GetAsync(alice, "api2")).Status, (int)(await GetAsync(alice, "api3")).Status };
        seen.Add(new { Ms = clock.Elapsed.TotalMilliseconds, Statuses = statuses });
        if (statuses.All(s => s == 401))
        {
            revoked = true;
            break;
        }
        await Task.Delay(500, ct);
    }
    await AppendAsync("outage-receiver-down", new
    {
        AdminStatus = (int)logout,
        RevokedOnReplicasThatWereUp = revoked,
        Samples = seen
    });
}

record Trial(int N, bool InitialOk, int AdminStatus, double AdminMs, double?[] RevokedMs, int[] OkAfterAck,
    string? Challenge, bool BobOk, bool ReloginOk, string? Error, long NonceRetries);

record SavedSession(string User, string Key, string Token);

sealed class Session(string user, ECDsa key, string token)
{
    public string User { get; } = user;
    public ECDsa Key { get; } = key;
    public string Token { get; } = token;
    public Dictionary<string, DpopGet> Clients { get; } = [];
}
