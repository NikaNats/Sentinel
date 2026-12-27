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
var json = new JsonSerializerOptions { WriteIndented = true, NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.AllowNamedFloatingPointLiterals };
var nonceRetries = 0L;
Directory.CreateDirectory("/out");

await WaitForStackAsync();
switch (mode)
{
    case "trials":
        var profile = args.Length > 2 ? args[2] : "single";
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
    case "live-prepare":
        await LivePrepareAsync();
        break;
    case "logout-during":
        await LogoutDuringAsync(args[1], args.Length > 2 ? args[2].Split(',', StringSplitOptions.RemoveEmptyEntries) : []);
        break;
    case "after-return":
        await AfterReturnAsync(args[1]);
        break;
    case "operator-revoke":
        await OperatorRevokeAsync(args[1]);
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
    // While receivers are stopped on purpose, wait only for the replicas that are meant to be up.
    var expectedUp = mode == "logout-during"
        ? (args.Length > 2 ? args[2].Split(',', StringSplitOptions.RemoveEmptyEntries) : [])
        : replicas;
    foreach (var replica in expectedUp)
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

// One trial starts from a clean state: alice has exactly two independent sessions, A1 and A2, each with its own
// token and proof key, and bob has one. Profiles:
//   single          session required on; the admin ends A1 by session id. A1 must end, A2 and bob must keep working.
//   all-sid         session required on; the admin logs alice out everywhere ("logout user"). A1 and A2 must end.
//   all-subject     session required off; the same call, with logout tokens that name only the user.
//   all-by-session  session required on; the admin ends A1 and then A2 by session id.
async Task TrialsAsync(int count, string profile)
{
    await SetSessionRequiredAsync(profile != "all-subject");
    var trials = new List<Trial>();
    string Reference(string sid) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sid)))[..8].ToLowerInvariant();
    string SidOf(Session s) => new JsonWebToken(s.Token).TryGetPayloadValue("sid", out string? v) ? v! : "";
    for (var n = 1; n <= count; n++)
    {
        try
        {
            var retriesBefore = Interlocked.Read(ref nonceRetries);
            // The other user logs in afresh each trial: the realm's access tokens live 15 minutes.
            var bob = await LoginAsync("bob");
            // End whatever the previous trial left. A logout names every token issued up to its second, so wait the second out.
            await AdminLogoutAsync("alice");
            for (var wait = 0; wait < 50 && (await SessionIdsAsync("alice")).Length > 0; wait++)
                await Task.Delay(100, ct);
            await Task.Delay(1100, ct);

            var a1 = await LoginAsync("alice");
            var a2 = await LoginAsync("alice");
            var sids = new[] { SidOf(a1), SidOf(a2) };
            var listed = await SessionIdsAsync("alice");
            if (sids[0] == sids[1] || sids.Any(string.IsNullOrEmpty) || listed.Length != 2 || sids.Any(s => !listed.Contains(s)))
                throw new InvalidOperationException($"The two logins did not give two independent sessions (listed {listed.Length}).");

            var initial = (await StatusesAsync(a1)).All(s => s == 200) && (await StatusesAsync(a2)).All(s => s == 200) &&
                (await StatusesAsync(bob)).All(s => s == 200);
            var admin = await AdminUserAsync("alice");
            var endsBoth = profile != "single";
            var ended = endsBoth ? new[] { a1, a2 } : new[] { a1 };
            var acknowledged = false;
            var clock = Stopwatch.StartNew();
            var polls = ended.Select(s => PollAsync(s, clock, () => Volatile.Read(ref acknowledged))).ToArray();
            var statuses = new List<int>();
            switch (profile)
            {
                case "single":
                    statuses.Add((int)await AdminEndSessionAsync(sids[0], admin));
                    break;
                case "all-by-session":
                    foreach (var sid in sids)
                        statuses.Add((int)await AdminEndSessionAsync(sid, admin));
                    break;
                default:
                    statuses.Add((int)await AdminLogoutAsync("alice", admin));
                    break;
            }

            var adminMs = clock.Elapsed.TotalMilliseconds;
            Volatile.Write(ref acknowledged, true);
            var observed = await Task.WhenAll(polls);
            // A few more rounds after the first refusals: the sessions that must stay valid, and the other user.
            var keptStatuses = new List<int>();
            for (var round = 0; round < 5; round++)
            {
                if (!endsBoth)
                    keptStatuses.AddRange(await StatusesAsync(a2));
                keptStatuses.AddRange(await StatusesAsync(bob));
                await Task.Delay(20, ct);
            }

            var keptOk = keptStatuses.All(s => s == 200);
            var reloginNow = await LoginAsync("alice");
            var reloginNowOk = (await StatusesAsync(reloginNow)).All(s => s == 200);
            await Task.Delay(1100, ct);
            var reloginNext = await LoginAsync("alice");
            var reloginNextOk = (await StatusesAsync(reloginNext)).All(s => s == 200);
            var tokens = ended.Select((s, i) => new TokenResult(i == 0 ? "A1" : "A2", Reference(SidOf(s)),
                Array.IndexOf(listed, SidOf(s)), observed[i].Select(o => o.Ms).ToArray(),
                observed[i].Select(o => o.OkAfterAck).ToArray(), observed[i].Select(o => o.Challenge).FirstOrDefault(c => c is not null))).ToArray();
            Console.WriteLine($"trial {n}: refs=[{Reference(sids[0])},{Reference(sids[1])}] listed_order=[{string.Join(",", sids.Select(s => Array.IndexOf(listed, s)))}] initial={initial} admin=[{string.Join(",", statuses)}] " +
                string.Join(" ", tokens.Select(t => $"{t.Name}_ms=[{string.Join(",", t.RevokedMs.Select(m => m?.ToString("F0") ?? "none"))}]")) +
                $" kept={keptOk} relogin_now={reloginNowOk} relogin_next={reloginNextOk}");
            trials.Add(new Trial(n, initial, statuses.ToArray(), adminMs, tokens, keptOk, reloginNowOk, reloginNextOk, null,
                Interlocked.Read(ref nonceRetries) - retriesBefore));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.WriteLine($"trial {n}: {ex.GetType().Name}: {ex.Message}");
            trials.Add(new Trial(n, false, [], 0, [], false, false, false, ex.GetType().Name + ": " + ex.Message, 0));
        }
    }

    string? Reason(Trial t) =>
        t.Error is not null ? "error" :
        !t.InitialOk ? "initial" :
        t.AdminStatuses.Length == 0 || t.AdminStatuses.Any(s => s is not (200 or 204)) ? "admin_status" :
        t.Tokens.Any(k => k.RevokedMs.Length != replicas.Length || k.RevokedMs.Any(m => m is null)) ? "session_not_revoked" :
        !t.KeptOk ? "other_session_or_user_blocked" :
        !t.ReloginNextOk ? "relogin_next_second" : null;
    var failed = trials.Where(t => Reason(t) is not null).ToList();
    var all = trials.SelectMany(t => t.Tokens).SelectMany(k => k.RevokedMs).Where(m => m is not null).Select(m => m!.Value).Order().ToArray();
    var slowest = trials.Where(t => Reason(t) is null).Select(t => t.Tokens.SelectMany(k => k.RevokedMs).Max()!.Value).Order().ToArray();
    double Percentile(double[] values, double p) => values.Length == 0 ? double.NaN : values[(int)Math.Min(values.Length - 1, Math.Ceiling(p * values.Length) - 1)];
    var summary = new
    {
        Trials = trials.Count,
        Failed = failed.Count,
        FailureReasons = failed.GroupBy(t => Reason(t)!).ToDictionary(g => g.Key, g => g.Count()),
        // Sessions that Keycloak ended but that every replica still accepted after 10 seconds, with their place in
        // Keycloak's session list (0 is first) and the reference that the receiver logs for a delivered logout.
        MissedSessions = trials.SelectMany(t => t.Tokens.Where(k => k.RevokedMs.Any(m => m is null))
            .Select(k => new { t.N, k.Name, k.SessionRef, k.ListIndex })).ToArray(),
        // Same-second relogin is reported and does not fail a trial: token times have a resolution of one second.
        ReloginSameSecondRefused = trials.Count(t => t.Error is null && !t.ReloginNowOk),
        OkAfterAdminCallReturned = trials.SelectMany(t => t.Tokens).Sum(k => k.OkAfterAck.Sum()),
        NonceRetries = Interlocked.Read(ref nonceRetries),
        PerReplicaMs = new { P50 = Percentile(all, .5), P95 = Percentile(all, .95), Max = all.Length == 0 ? double.NaN : all[^1] },
        AllReplicasMs = new { P50 = Percentile(slowest, .5), P95 = Percentile(slowest, .95), Max = slowest.Length == 0 ? double.NaN : slowest[^1] },
        Challenge = trials.SelectMany(t => t.Tokens).Select(k => k.Challenge).FirstOrDefault(c => c is not null),
        Notes = "Times run from just before the admin request and include sequential polling. Failed trials stay in the list."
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
    var admin = await AdminUserAsync("alice");
    var loggedOutAt = DateTimeOffset.UtcNow;
    var logout = await AdminLogoutAsync("alice", admin);
    await SaveOperatorInfoAsync(admin.Id!, loggedOutAt);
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

async Task SaveOperatorInfoAsync(string subject, DateTimeOffset loggedOutAt) =>
    await File.WriteAllTextAsync("/out/operator.json", JsonSerializer.Serialize(new { Subject = subject, LoggedOutAt = loggedOutAt.ToUnixTimeSeconds() }), ct);

// Two users with live sessions, no logout yet.
async Task LivePrepareAsync()
{
    var alice = await LoginAsync("alice");
    var bob = await LoginAsync("bob");
    var before = new { Alice = await StatusesAsync(alice), Bob = await StatusesAsync(bob) };
    await SaveStateAsync(alice, bob);
    await AppendAsync("outage-live-prepare", before);
}

// The admin logs alice out while some receivers may be down. Only the replicas in `up` are polled.
async Task LogoutDuringAsync(string label, string[] up)
{
    var state = await LoadStateAsync();
    var alice = state["alice"];
    var admin = await AdminUserAsync("alice");
    var loggedOutAt = DateTimeOffset.UtcNow;
    var logout = await AdminLogoutAsync("alice", admin);
    await SaveOperatorInfoAsync(admin.Id!, loggedOutAt);
    var clock = Stopwatch.StartNew();
    var seen = new List<object>();
    var revoked = up.Length == 0 ? (bool?)null : false;
    while (up.Length > 0 && clock.Elapsed < TimeSpan.FromSeconds(15))
    {
        var statuses = new List<int>();
        foreach (var replica in up)
            statuses.Add((int)(await GetAsync(alice, replica)).Status);
        seen.Add(new { Ms = clock.Elapsed.TotalMilliseconds, Statuses = statuses });
        if (statuses.All(x => x == 401))
        {
            revoked = true;
            break;
        }
        await Task.Delay(300, ct);
    }
    var bobStatuses = new List<int>();
    foreach (var replica in up)
        bobStatuses.Add((int)(await GetAsync(state["bob"], replica)).Status);
    await AppendAsync($"outage-{label}", new
    {
        AdminStatus = (int)logout,
        ReplicasPolled = up,
        RevokedOnReplicasThatWereUp = revoked,
        BobOnReplicasThatWereUp = bobStatuses,
        Samples = seen
    });
}

// After replicas or Redis are back: wait until the other user is served everywhere, then see what alice gets.
async Task AfterReturnAsync(string label)
{
    var state = await LoadStateAsync();
    var clock = Stopwatch.StartNew();
    double? readyMs = null;
    while (clock.Elapsed < TimeSpan.FromSeconds(90))
    {
        try
        {
            if ((await StatusesAsync(state["bob"])).All(x => x == 200))
            {
                readyMs = clock.Elapsed.TotalMilliseconds;
                break;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { }
        await Task.Delay(250, ct);
    }
    var alice = await StatusesAsync(state["alice"]);
    await AppendAsync($"outage-{label}", new
    {
        ReadyAfterMs = readyMs,
        AliceOldTokenStatuses = alice,
        AliceOldTokenStillRevoked = alice.All(x => x == 401)
    });
}

// The operator's recovery: revoke every token the user held at the logout time, through ISubjectRevocationStore.
async Task OperatorRevokeAsync(string label)
{
    var state = await LoadStateAsync();
    var info = JsonSerializer.Deserialize<JsonElement>(await File.ReadAllTextAsync("/out/operator.json", ct));
    var subject = info.GetProperty("Subject").GetString()!;
    var loggedOutAt = info.GetProperty("LoggedOutAt").GetInt64();
    using var request = new HttpRequestMessage(HttpMethod.Post,
        $"https://api2:8443/demo/operator/revoke?sub={Uri.EscapeDataString(subject)}&before={loggedOutAt}");
    using var response = await http.SendAsync(request, ct);
    var old = await StatusesAsync(state["alice"]);
    var bob = await StatusesAsync(state["bob"]);
    await Task.Delay(1100, ct);
    var fresh = await LoginAsync("alice");
    var freshStatuses = await StatusesAsync(fresh);
    await AppendAsync($"outage-{label}", new
    {
        OperatorCallStatus = (int)response.StatusCode,
        OldTokenAfterRecovery = old,
        OldTokenRevoked = old.All(x => x == 401),
        OtherUserAfterRecovery = bob,
        OtherUserServed = bob.All(x => x == 200),
        LaterLoginAfterRecovery = freshStatuses,
        LaterLoginServed = freshStatuses.All(x => x == 200)
    });
}

record TokenResult(string Name, string SessionRef, int ListIndex, double?[] RevokedMs, int[] OkAfterAck, string? Challenge);

record Trial(int N, bool InitialOk, int[] AdminStatuses, double AdminMs, TokenResult[] Tokens, bool KeptOk,
    bool ReloginNowOk, bool ReloginNextOk, string? Error, long NonceRetries);

record SavedSession(string User, string Key, string Token);

sealed class Session(string user, ECDsa key, string token)
{
    public string User { get; } = user;
    public ECDsa Key { get; } = key;
    public string Token { get; } = token;
    public Dictionary<string, DpopGet> Clients { get; } = [];
}
