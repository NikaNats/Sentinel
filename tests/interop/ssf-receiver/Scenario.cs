using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using Sentinel.SSF;

namespace Sentinel.Interop.SsfReceiver;

internal sealed record Outcome(string Verdict, string Detail, string Log);

/// <summary>What a receiver does in each test module: the suite observes it and gives the verdict.</summary>
internal static class Scenario
{
    public const string UserIssuer = "https://idp.receiver.example";
    public const string User = "alice";
    public const string Email = "bob@receiver.example";
    public const string EmailUser = "bob";
    private const string AccessToken = "conformance-run-transmitter-token";
    private const string Caep = "https://schemas.openid.net/secevent/caep/event-type/";
    private const string Risc = "https://schemas.openid.net/secevent/risc/event-type/";

    private static readonly string[] Events =
    [
        Caep + "session-revoked", Caep + "credential-change", Caep + "device-compliance-change",
        Caep + "risk-level-change", Caep + "assurance-level-change", Caep + "token-claims-change",
        Caep + "session-established", Caep + "session-presented",
        Risc + "account-credential-change-required", Risc + "account-purged", Risc + "account-disabled",
        Risc + "account-enabled", Risc + "identifier-changed", Risc + "identifier-recycled",
        Risc + "credential-compromise", Risc + "opt-in", Risc + "opt-out-initiated", Risc + "opt-out-cancelled",
        Risc + "opt-out-effective", Risc + "recovery-activated", Risc + "recovery-information-changed",
        Risc + "sessions-revoked"
    ];

    public static JsonObject Configuration(string profile)
    {
        var subjects = new JsonArray(
            new JsonObject { ["format"] = "email", ["email"] = Email },
            new JsonObject { ["format"] = "iss_sub", ["iss"] = UserIssuer, ["sub"] = User });
        if (profile == "default")
        {
            subjects.Add((JsonNode)new JsonObject
            {
                ["format"] = "complex",
                ["user"] = new JsonObject { ["format"] = "iss_sub", ["iss"] = UserIssuer, ["sub"] = User },
                ["session"] = new JsonObject { ["format"] = "opaque", ["id"] = "session-1" }
            });
        }

        return new JsonObject
        {
            ["alias"] = "sentinel-ssf",
            ["description"] = "Sentinel SSF receiver",
            ["ssf"] = new JsonObject
            {
                ["stream"] = new JsonObject { ["audience"] = Receiver.Audience },
                ["subjects"] = new JsonObject { ["valid"] = subjects },
                ["transmitter"] = new JsonObject { ["access_token"] = AccessToken }
            }
        };
    }

    public static async Task<Outcome> RunAsync(Suite suite, Module module)
    {
        var id = await suite.StartAsync(module);
        var detail = "";
        try
        {
            var issuer = await suite.GetIssuerAsync(id);
            await using var receiver = await Receiver.StartAsync(issuer);
            using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, CheckCertificateRevocationList = true });
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", AccessToken);
            var client = await SsfStreamClient.ConnectAsync(http, issuer, receiver.VerificationState);

            await ActAsync(module.Name, client, receiver);
            detail = $"answers: {string.Join(',', receiver.Answers)}";
            if (module.Name is "openid-ssf-receiver-stream-supported-events" or "openid-ssf-receiver-stream-caep-interop"
                && !(receiver.Users.Revoked.Contains(User) && receiver.Users.Revoked.Contains(EmailUser)))
            {
                // The suite sees only the acknowledgement. Check that the events also took effect.
                return new Outcome("FAILED", "acknowledged events revoked nobody", await suite.GetLogAsync(id));
            }
        }
        catch (Exception ex) when (ex is SsfStreamException or HttpRequestException or InvalidOperationException)
        {
            return new Outcome("FAILED", ex.Message, await suite.GetLogAsync(id));
        }

        var status = await suite.WaitAsync(id, TimeSpan.FromSeconds(120), "FINISHED", "INTERRUPTED");
        var result = status == "FINISHED" ? await suite.GetResultAsync(id) : status;
        return new Outcome(result, detail, await suite.GetLogAsync(id));
    }

    private static async Task ActAsync(string module, SsfStreamClient client, Receiver receiver)
    {
        if (module == "openid-ssf-receiver-stream-issuer-mismatch")
        {
            try
            {
                await client.CreateAsync(Receiver.Endpoint, Receiver.AuthToken, Events);
            }
            catch (SsfStreamException ex) when (ex.Message.Contains("different issuer", StringComparison.Ordinal))
            {
                return;
            }

            throw new InvalidOperationException("The client accepted a stream of a different issuer.");
        }

        var stream = (await client.CreateAsync(Receiver.Endpoint, Receiver.AuthToken, Events)).Id;
        switch (module)
        {
            case "openid-ssf-receiver-happypath":
                await client.GetAsync(stream);
                await client.UpdateAsync(stream, Events[..2]);
                await client.ReplaceAsync(stream, Receiver.Endpoint, Receiver.AuthToken, Events);
                break;

            case "openid-ssf-receiver-stream-create-delete":
                break;

            case "openid-ssf-receiver-stream-status-update":
                await client.SetStatusAsync(stream, "paused");
                await client.SetStatusAsync(stream, "enabled");
                await receiver.WaitForSetsAsync(2);
                break;

            case "openid-ssf-receiver-unsolicited-stream-verification":
                await receiver.WaitForSetsAsync(1);
                break;

            case "openid-ssf-receiver-verification-wrong-state":
            case "openid-ssf-receiver-verification-wrong-subject":
                await client.RequestVerificationAsync(stream);
                await receiver.WaitForSetsAsync(1);
                await client.RequestVerificationAsync(stream);
                await receiver.WaitForSetsAsync(2);
                break;

            case "openid-ssf-receiver-transmitter-initiated-status-change":
                await client.RequestVerificationAsync(stream);
                await receiver.WaitForSetsAsync(4, quietSeconds: 10);
                break;

            case "openid-ssf-receiver-removed-subject-event":
                await client.RequestVerificationAsync(stream);
                await receiver.WaitForSetsAsync(1);
                await client.RemoveSubjectAsync(stream, new JsonObject { ["format"] = "email", ["email"] = Email });
                await receiver.WaitForSetsAsync(2);
                break;

            case "openid-ssf-receiver-stream-caep-interop":
                await client.GetAsync(stream);
                await client.GetStatusAsync(stream);
                await client.RequestVerificationAsync(stream);
                await receiver.WaitForSetsAsync(5, quietSeconds: 15);
                break;

            default:
                // Verify the stream, answer everything the transmitter sends, and leave when it stops.
                await client.RequestVerificationAsync(stream);
                await receiver.WaitForSetsAsync(module switch
                {
                    "openid-ssf-receiver-invalid-set-rejection" => 5,
                    "openid-ssf-receiver-verification-behind-queued-events" => 4,
                    "openid-ssf-receiver-redelivered-set" => 3,
                    _ => 1
                }, quietSeconds: 15);
                break;
        }

        await client.DeleteAsync(stream);
    }
}
