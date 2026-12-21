using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sentinel.SSF;

/// <summary>
///     Registers this receiver with an SSF 1.0 transmitter: creates and manages the event stream that delivers to
///     Sentinel's push endpoint.
/// </summary>
/// <remarks>
///     The <see cref="HttpClient" /> authenticates to the transmitter. Give it a default <c>Authorization</c> header,
///     or a handler that obtains short-lived access tokens. Redirects should be disabled on its handler.
/// </remarks>
public sealed class SsfStreamClient
{
    private const int MaxResponseBytes = 1024 * 1024;
    private const string PushDelivery = "urn:ietf:rfc:8935";
    private readonly HttpClient _http;
    private readonly JsonElement _metadata;
    private readonly SsfVerificationState? _verificationState;

    private SsfStreamClient(HttpClient http, string issuer, JsonElement metadata, SsfVerificationState? verificationState)
    {
        _http = http;
        Issuer = issuer;
        _metadata = metadata;
        _verificationState = verificationState;
    }

    /// <summary>Gets the transmitter's issuer.</summary>
    public string Issuer { get; }

    /// <summary>Reads the transmitter's configuration metadata and checks that it belongs to the issuer.</summary>
    /// <param name="http">The authenticated client.</param>
    /// <param name="issuer">The transmitter's issuer, an HTTPS URL.</param>
    /// <param name="verificationState">Creates the state of verification requests; required to request one.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public static async Task<SsfStreamClient> ConnectAsync(HttpClient http, string issuer,
        SsfVerificationState? verificationState = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(http);
        var metadata = await SendAsync(http, HttpMethod.Get, GetMetadataAddress(issuer), null, cancellationToken);
        if (GetString(metadata, "issuer") != issuer)
        {
            throw new SsfStreamException("The transmitter metadata names a different issuer.");
        }

        return new SsfStreamClient(http, issuer, metadata, verificationState);
    }

    /// <summary>
    ///     The address of the transmitter's metadata: <c>/.well-known/ssf-configuration</c> inserted between the host
    ///     and the path of the issuer (SSF 1.0 section 7.2).
    /// </summary>
    public static Uri GetMetadataAddress(string issuer)
    {
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps
            || uri.Query.Length > 0 || uri.Fragment.Length > 0)
        {
            throw new ArgumentException("The issuer must be an HTTPS URL without a query or fragment.", nameof(issuer));
        }

        return new Uri($"{uri.GetLeftPart(UriPartial.Authority)}/.well-known/ssf-configuration{uri.AbsolutePath.TrimEnd('/')}");
    }

    /// <summary>Creates a stream that pushes the requested events to this receiver.</summary>
    /// <param name="endpoint">The public HTTPS address of the receiver's event endpoint.</param>
    /// <param name="authToken">The value of <c>Ssf:AuthToken</c>; the transmitter sends it as a bearer credential.</param>
    /// <param name="events">The event type URIs to request.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<SsfStream> CreateAsync(Uri endpoint, string authToken, IEnumerable<string> events,
        CancellationToken cancellationToken = default)
    {
        var body = StreamRequest(events, endpoint, authToken);
        var created = await SendAsync(HttpMethod.Post, "configuration_endpoint", null, body, cancellationToken);
        var stream = ReadStream(created);

        // SSF 1.0 section 8.1.1.1: the receiver must confirm the issuer before it uses the stream.
        if (stream.Issuer != Issuer)
        {
            await DeleteAsync(stream.Id, cancellationToken);
            throw new SsfStreamException("The transmitter created a stream for a different issuer; it was deleted.");
        }

        return stream;
    }

    /// <summary>Reads one stream.</summary>
    public async Task<SsfStream> GetAsync(string streamId, CancellationToken cancellationToken = default) =>
        ReadStream(await SendAsync(HttpMethod.Get, "configuration_endpoint", streamId, null, cancellationToken));

    /// <summary>Changes the requested events and leaves the other properties as they are.</summary>
    public async Task<SsfStream> UpdateAsync(string streamId, IEnumerable<string> events,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(streamId);
        var body = StreamRequest(events);
        body["stream_id"] = streamId;
        return ReadStream(await SendAsync(HttpMethod.Patch, "configuration_endpoint", null, body, cancellationToken));
    }

    /// <summary>
    ///     Replaces the requested events and the delivery settings, for example after a change of
    ///     <c>Ssf:AuthToken</c>.
    /// </summary>
    public async Task<SsfStream> ReplaceAsync(string streamId, Uri endpoint, string authToken,
        IEnumerable<string> events, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(streamId);
        var body = StreamRequest(events, endpoint, authToken);
        body["stream_id"] = streamId;
        return ReadStream(await SendAsync(HttpMethod.Put, "configuration_endpoint", null, body, cancellationToken));
    }

    /// <summary>Deletes the stream.</summary>
    public Task DeleteAsync(string streamId, CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Delete, "configuration_endpoint", streamId, null, cancellationToken);

    /// <summary>Reads the stream status: <c>enabled</c>, <c>paused</c> or <c>disabled</c>.</summary>
    public async Task<string> GetStatusAsync(string streamId, CancellationToken cancellationToken = default) =>
        GetString(await SendAsync(HttpMethod.Get, "status_endpoint", streamId, null, cancellationToken), "status")
        ?? throw new SsfStreamException("The transmitter's answer has no status.");

    /// <summary>Changes the stream status.</summary>
    public Task SetStatusAsync(string streamId, string status, CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Post, "status_endpoint", null,
            new JsonObject { ["stream_id"] = streamId, ["status"] = status }, cancellationToken);

    /// <summary>
    ///     Asks the transmitter for a verification event. <see cref="SsfVerificationEventHandler" /> checks the state
    ///     of the event when it arrives.
    /// </summary>
    public Task RequestVerificationAsync(string streamId, CancellationToken cancellationToken = default)
    {
        var state = (_verificationState ?? throw new InvalidOperationException(
            "Connect with an SsfVerificationState to request a verification.")).Create(streamId);
        return SendAsync(HttpMethod.Post, "verification_endpoint", null,
            new JsonObject { ["stream_id"] = streamId, ["state"] = state }, cancellationToken);
    }

    /// <summary>Adds a subject to the stream, for transmitters that do not include all subjects by default.</summary>
    public Task AddSubjectAsync(string streamId, JsonObject subject, CancellationToken cancellationToken = default) =>
        ChangeSubjectAsync("add_subject_endpoint", streamId, subject, cancellationToken);

    /// <summary>Removes a subject. The transmitter may still deliver events about it for a while.</summary>
    public Task RemoveSubjectAsync(string streamId, JsonObject subject, CancellationToken cancellationToken = default) =>
        ChangeSubjectAsync("remove_subject_endpoint", streamId, subject, cancellationToken);

    private Task<JsonElement> ChangeSubjectAsync(string endpoint, string streamId, JsonObject subject, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(subject);
        return SendAsync(HttpMethod.Post, endpoint, null,
            new JsonObject { ["stream_id"] = streamId, ["subject"] = subject.DeepClone() }, ct);
    }

    private Task<JsonElement> SendAsync(HttpMethod method, string endpointName, string? streamId, JsonObject? body,
        CancellationToken ct)
    {
        var endpoint = GetString(_metadata, endpointName);
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new SsfStreamException($"The transmitter does not offer a usable {endpointName}.");
        }

        if (streamId is not null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(streamId);
            var separator = uri.Query.Length > 0 ? '&' : '?';
            uri = new Uri($"{uri.AbsoluteUri}{separator}stream_id={Uri.EscapeDataString(streamId)}");
        }

        return SendAsync(_http, method, uri, body, ct);
    }

    private static async Task<JsonElement> SendAsync(HttpClient http, HttpMethod method, Uri uri, JsonObject? body,
        CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, uri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (body is not null)
        {
            request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        }

        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw new SsfStreamException(string.Create(CultureInfo.InvariantCulture,
                $"The transmitter answered {method} with status {(int)response.StatusCode}."))
            {
                StatusCode = response.StatusCode
            };
        }

        await response.Content.LoadIntoBufferAsync(MaxResponseBytes, ct);
        var content = await response.Content.ReadAsByteArrayAsync(ct);
        if (content.Length == 0)
        {
            return default;
        }

        try
        {
            using var document = JsonDocument.Parse(content);
            return document.RootElement.Clone();
        }
        catch (JsonException ex)
        {
            throw new SsfStreamException("The transmitter's answer is not valid JSON.", ex);
        }
    }

    private static JsonObject StreamRequest(IEnumerable<string> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        return new JsonObject
        {
            ["events_requested"] = new JsonArray([.. events.Select(e => (JsonNode?)JsonValue.Create(e))])
        };
    }

    private static JsonObject StreamRequest(IEnumerable<string> events, Uri endpoint, string authToken)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(authToken);
        if (endpoint.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("The delivery endpoint must use HTTPS.", nameof(endpoint));
        }

        var body = StreamRequest(events);
        body["delivery"] = new JsonObject
        {
            ["method"] = PushDelivery,
            ["endpoint_url"] = endpoint.AbsoluteUri,
            ["authorization_header"] = $"Bearer {authToken}"
        };
        return body;
    }

    private static SsfStream ReadStream(JsonElement json)
    {
        var id = GetString(json, "stream_id") ?? throw new SsfStreamException("The transmitter's answer has no stream_id.");
        IReadOnlyList<string> delivered = json.TryGetProperty("events_delivered", out var events)
                                          && events.ValueKind == JsonValueKind.Array
            ? [.. events.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!)]
            : [];
        return new SsfStream(id, GetString(json, "iss"), delivered);
    }

    private static string? GetString(JsonElement json, string name) =>
        json.ValueKind == JsonValueKind.Object && json.TryGetProperty(name, out var value)
                                               && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}

/// <summary>An event stream at the transmitter.</summary>
/// <param name="Id">The <c>stream_id</c>.</param>
/// <param name="Issuer">The issuer of the stream's SETs.</param>
/// <param name="EventsDelivered">The event types that the transmitter will deliver.</param>
public sealed record SsfStream(string Id, string? Issuer, IReadOnlyList<string> EventsDelivered);

/// <summary>The transmitter refused a request or answered with something that is not usable.</summary>
public sealed class SsfStreamException : Exception
{
    /// <summary>Initializes a new instance.</summary>
    public SsfStreamException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }

    /// <summary>Gets the HTTP status of the transmitter's answer, when it refused the request.</summary>
    public HttpStatusCode? StatusCode { get; init; }
}
