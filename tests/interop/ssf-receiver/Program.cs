using System.Globalization;
using System.Text.Json.Nodes;
using Sentinel.Interop.SsfReceiver;

// Runs the OpenID Foundation's Shared Signals receiver plans against Sentinel's own endpoint and stream client.
using var suite = new Suite(new Uri(Environment.GetEnvironmentVariable("SUITE_URL") ?? "https://localhost:8443"));
var evidence = Environment.GetEnvironmentVariable("ARTIFACTS_DIR") ?? "artifacts/ssf";
Directory.CreateDirectory(evidence);

var results = new JsonArray();
var failed = false;
foreach (var (plan, profile, minimum) in new[]
         {
             ("openid-ssf-receiver-test-plan", "default", 14),
             ("openid-ssf-receiver-caep-test-plan", "caep_interop", 11)
         })
{
    // The profile is a variant of the first plan and part of the second one.
    var variant = new JsonObject { ["ssf_delivery_mode"] = "push", ["ssf_auth_mode"] = "static" };
    if (profile == "default")
    {
        variant["ssf_profile"] = profile;
    }

    var modules = await suite.CreatePlanAsync(plan, variant, Scenario.Configuration(profile));
    if (modules.Count < minimum)
    {
        await Console.Error.WriteLineAsync(string.Create(CultureInfo.InvariantCulture,
            $"{plan} has {modules.Count} modules; expected at least {minimum}."));
        failed = true;
    }

    foreach (var module in modules)
    {
        var outcome = await Scenario.RunAsync(suite, module);
        await Console.Out.WriteLineAsync($"{outcome.Verdict,-8} {profile,-13} {module.Name} {outcome.Detail}");
        await File.WriteAllTextAsync(Path.Combine(evidence, $"{profile}-{module.Name}.json"), outcome.Log);
        results.Add(new JsonObject
        {
            ["plan"] = plan,
            ["module"] = module.Name,
            ["result"] = outcome.Verdict,
            ["detail"] = outcome.Detail
        });
        failed |= outcome.Verdict != "PASSED";
    }
}

await File.WriteAllTextAsync(Path.Combine(evidence, "ssf-result.json"), results.ToJsonString());
return failed ? 1 : 0;
