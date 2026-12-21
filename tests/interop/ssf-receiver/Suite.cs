using System.Text;
using System.Text.Json.Nodes;

namespace Sentinel.Interop.SsfReceiver;

internal sealed record Module(string PlanId, string Name, string Variant);

/// <summary>The REST API of the OpenID Foundation conformance suite.</summary>
internal sealed class Suite(Uri address) : IDisposable
{
    private readonly HttpClient _http = new() { BaseAddress = address, Timeout = TimeSpan.FromSeconds(60) };

    public async Task<List<Module>> CreatePlanAsync(string name, JsonObject variant, JsonObject configuration)
    {
        var plan = await PostAsync($"api/plan?planName={name}&variant={Escape(variant)}", configuration);
        return
        [
            .. plan["modules"]!.AsArray().Select(m => new Module((string)plan["id"]!, (string)m!["testModule"]!,
                (m["variant"] as JsonObject ?? []).ToJsonString()))
        ];
    }

    /// <summary>Starts a module and returns its id once it waits for the receiver.</summary>
    public async Task<string> StartAsync(Module module)
    {
        var runner = await PostAsync(
            $"api/runner?test={module.Name}&plan={module.PlanId}&variant={Uri.EscapeDataString(module.Variant)}", null);
        var id = (string)runner["id"]!;
        if (await WaitAsync(id, TimeSpan.FromSeconds(60), "CONFIGURED", "WAITING", "FINISHED", "INTERRUPTED")
            == "CONFIGURED")
        {
            await PostAsync($"api/runner/{id}", null);
            await WaitAsync(id, TimeSpan.FromSeconds(60), "WAITING", "FINISHED", "INTERRUPTED");
        }

        return id;
    }

    public async Task<string> GetIssuerAsync(string id) =>
        (string)(await GetAsync($"api/runner/{id}"))["exposed"]!["ssf_issuer"]!;

    public async Task<string> WaitAsync(string id, TimeSpan timeout, params string[] states)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (true)
        {
            var status = (string)(await GetAsync($"api/info/{id}"))["status"]!;
            if (states.Contains(status) || DateTime.UtcNow > deadline)
            {
                return status;
            }

            await Task.Delay(500);
        }
    }

    public async Task<string> GetResultAsync(string id) =>
        (string?)(await GetAsync($"api/info/{id}"))["result"] ?? "UNKNOWN";

    public Task<string> GetLogAsync(string id) => _http.GetStringAsync($"api/log/{id}");

    public void Dispose() => _http.Dispose();

    private static string Escape(JsonObject json) => Uri.EscapeDataString(json.ToJsonString());

    private async Task<JsonNode> GetAsync(string path) => JsonNode.Parse(await _http.GetStringAsync(path))!;

    private async Task<JsonNode> PostAsync(string path, JsonObject? body)
    {
        using var content = body is null
            ? null
            : new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        using var response = await _http.PostAsync(path, content);
        var answer = await response.Content.ReadAsStringAsync();
        return response.IsSuccessStatusCode
            ? JsonNode.Parse(answer)!
            : throw new InvalidOperationException($"{path.Split('?')[0]} answered {(int)response.StatusCode}: {answer}");
    }
}
