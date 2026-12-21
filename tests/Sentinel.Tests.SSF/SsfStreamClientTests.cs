using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sentinel.Tests.SSF;

public sealed class SsfStreamClientTests : IDisposable
{
    private const string Issuer = "https://tx.example/tenant";
    private const string StreamJson =
        """{"stream_id":"s 1","iss":"https://tx.example/tenant","events_delivered":["urn:a",7]}""";
    private const string Metadata =
        """
        {"issuer":"https://tx.example/tenant","jwks_uri":"https://tx.example/jwks",
         "configuration_endpoint":"https://tx.example/streams","status_endpoint":"https://tx.example/status?v=1",
         "verification_endpoint":"https://tx.example/verify","add_subject_endpoint":"https://tx.example/add",
         "remove_subject_endpoint":"https://tx.example/remove"}
        """;
    private static readonly Uri Endpoint = new("https://rs.example/v1/ssf/events");
    private readonly Transmitter _tx = new();
    private readonly HttpClient _http;

    public SsfStreamClientTests() => _http = new HttpClient(_tx);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _http.Dispose();
        _tx.Dispose();
    }

    private async Task<SsfStreamClient> Connect(string metadata = Metadata, SsfVerificationState? state = null)
    {
        _tx.Enqueue(metadata);
        return await SsfStreamClient.ConnectAsync(_http, Issuer, state, Ct);
    }

    [Theory]
    [InlineData("https://tx.example", "https://tx.example/.well-known/ssf-configuration")]
    [InlineData("https://tx.example/", "https://tx.example/.well-known/ssf-configuration")]
    [InlineData("https://tx.example:8443/a/b", "https://tx.example:8443/.well-known/ssf-configuration/a/b")]
    public void InsertsTheWellKnownPath(string issuer, string expected) =>
        SsfStreamClient.GetMetadataAddress(issuer).AbsoluteUri.Should().Be(expected);

    [Theory]
    [InlineData("http://tx.example")]
    [InlineData("tx.example")]
    [InlineData("https://tx.example?a=b")]
    [InlineData("https://tx.example#a")]
    public void RequiresAnHttpsIssuer(string issuer) =>
        ((Action)(() => SsfStreamClient.GetMetadataAddress(issuer))).Should().Throw<ArgumentException>()
        .WithMessage("The issuer must be an HTTPS URL*");

    [Fact]
    public async Task ReadsMetadataOfTheIssuerOnly()
    {
        (await Connect()).Issuer.Should().Be(Issuer);
        _tx.Requests.Should().Equal("GET https://tx.example/.well-known/ssf-configuration/tenant ");

        await Expect(() => Connect("""{"issuer":"https://evil.example"}"""), "The transmitter metadata names a different issuer.");
        await Expect(() => Connect("[]"), "The transmitter metadata names a different issuer.");
    }

    [Fact]
    public async Task CreatesAPushStream()
    {
        var client = await Connect();
        _tx.Enqueue(StreamJson, HttpStatusCode.Created);

        var stream = await client.CreateAsync(Endpoint, "token", ["urn:a", "urn:b"], Ct);

        stream.Id.Should().Be("s 1");
        stream.Issuer.Should().Be(Issuer);
        stream.EventsDelivered.Should().Equal("urn:a");
        _tx.Requests[^1].Should().Be("POST https://tx.example/streams "
            + """{"events_requested":["urn:a","urn:b"],"delivery":{"method":"urn:ietf:rfc:8935","endpoint_url":"https://rs.example/v1/ssf/events","authorization_header":"Bearer token"}}""");
        _tx.ContentType.Should().Be("application/json; charset=utf-8");
        _tx.Accept.Should().Be("application/json");
    }

    [Fact]
    public async Task DeletesAStreamThatHasAnotherIssuer()
    {
        var client = await Connect();
        _tx.Enqueue("""{"stream_id":"s 1","iss":"https://evil.example"}""");
        _tx.Enqueue("", HttpStatusCode.NoContent);

        await Expect(() => client.CreateAsync(Endpoint, "token", [], Ct),
            "The transmitter created a stream for a different issuer; it was deleted.");

        _tx.Requests[^1].Should().Be("DELETE https://tx.example/streams?stream_id=s%201 ");
    }

    [Fact]
    public async Task ManagesTheStream()
    {
        var client = await Connect();
        _tx.Enqueue(StreamJson);
        _tx.Enqueue("""{"stream_id":"s"}""");
        _tx.Enqueue("""{"stream_id":"s","events_delivered":7}""");
        _tx.Enqueue("""{"stream_id":"s","status":"paused"}""");
        _tx.Enqueue("{}");
        _tx.Enqueue("");
        _tx.Enqueue("");
        _tx.Enqueue("");

        (await client.GetAsync("s 1", Ct)).Id.Should().Be("s 1");
        (await client.UpdateAsync("s", ["urn:a"], Ct)).EventsDelivered.Should().BeEmpty();
        (await client.ReplaceAsync("s", Endpoint, "t2", ["urn:a"], Ct)).EventsDelivered.Should().BeEmpty();
        (await client.GetStatusAsync("s&x", Ct)).Should().Be("paused");
        await client.SetStatusAsync("s", "enabled", Ct);
        var subject = new JsonObject { ["format"] = "opaque", ["id"] = "u" };
        await client.AddSubjectAsync("s", subject, Ct);
        await client.RemoveSubjectAsync("s", subject, Ct);
        await client.DeleteAsync("s", Ct);

        _tx.Requests.Skip(1).Should().Equal(
            "GET https://tx.example/streams?stream_id=s%201 ",
            """PATCH https://tx.example/streams {"events_requested":["urn:a"],"stream_id":"s"}""",
            """PUT https://tx.example/streams {"events_requested":["urn:a"],"delivery":{"method":"urn:ietf:rfc:8935","endpoint_url":"https://rs.example/v1/ssf/events","authorization_header":"Bearer t2"},"stream_id":"s"}""",
            "GET https://tx.example/status?v=1&stream_id=s%26x ",
            """POST https://tx.example/status?v=1 {"stream_id":"s","status":"enabled"}""",
            """POST https://tx.example/add {"stream_id":"s","subject":{"format":"opaque","id":"u"}}""",
            """POST https://tx.example/remove {"stream_id":"s","subject":{"format":"opaque","id":"u"}}""",
            "DELETE https://tx.example/streams?stream_id=s ");
    }

    [Fact]
    public async Task RequestsAVerificationThatItsHandlerAccepts()
    {
        var state = new SsfVerificationState("secret");
        var client = await Connect(state: state);
        _tx.Enqueue("", HttpStatusCode.NoContent);

        await client.RequestVerificationAsync("s", Ct);

        _tx.Requests[^1].Should().StartWith("POST https://tx.example/verify ");
        using var body = JsonDocument.Parse(_tx.Requests[^1]["POST https://tx.example/verify ".Length..]);
        body.RootElement.GetProperty("stream_id").GetString().Should().Be("s");
        state.IsValid(body.RootElement.GetProperty("state").GetString(), "s").Should().BeTrue();
    }

    [Fact]
    public async Task VerificationNeedsAState()
    {
        var client = await Connect();

        await ((Func<Task>)(() => client.RequestVerificationAsync("s", Ct))).Should()
            .ThrowAsync<InvalidOperationException>().WithMessage("Connect with an SsfVerificationState*");
    }

    [Fact]
    public async Task ReportsRefusalsAndUnusableAnswers()
    {
        var client = await Connect();

        _tx.Enqueue("{}", HttpStatusCode.Forbidden);
        (await Expect(() => client.GetAsync("s", Ct), "The transmitter answered GET with status 403."))
            .StatusCode.Should().Be(HttpStatusCode.Forbidden);
        _tx.Enqueue("not json");
        (await Expect(() => client.GetAsync("s", Ct), "The transmitter's answer is not valid JSON."))
            .InnerException.Should().BeAssignableTo<JsonException>();
        _tx.Enqueue("{}");
        await Expect(() => client.GetAsync("s", Ct), "The transmitter's answer has no stream_id.");
        _tx.Enqueue("""{"status":7}""");
        await Expect(() => client.GetStatusAsync("s", Ct), "The transmitter's answer has no status.");
        _tx.Enqueue(new string(' ', (1024 * 1024) + 1));
        await ((Func<Task>)(() => client.GetAsync("s", Ct))).Should().ThrowAsync<HttpRequestException>();
    }

    [Theory]
    [InlineData("")]
    [InlineData(""","configuration_endpoint":"http://tx.example/streams" """)]
    [InlineData(""","configuration_endpoint":"/streams" """)]
    public async Task SendsCredentialsOnlyToHttpsEndpoints(string endpoint)
    {
        var client = await Connect($$"""{"issuer":"{{Issuer}}"{{endpoint}}}""");

        await Expect(() => client.GetAsync("s", Ct), "The transmitter does not offer a usable configuration_endpoint.");
        _tx.Requests.Should().HaveCount(1);
    }

    [Fact]
    public async Task ChecksItsArguments()
    {
        var client = await Connect();

        await Refuses(() => SsfStreamClient.ConnectAsync(null!, Issuer, null, Ct));
        await Refuses(() => client.CreateAsync(null!, "t", [], Ct));
        await Refuses(() => client.CreateAsync(Endpoint, " ", [], Ct));
        await Refuses(() => client.CreateAsync(Endpoint, "t", null!, Ct));
        await Refuses(() => client.CreateAsync(new Uri("http://rs.example/"), "t", [], Ct));
        await Refuses(() => client.ReplaceAsync(" ", Endpoint, "t", [], Ct));
        await Refuses(() => client.UpdateAsync(" ", [], Ct));
        await Refuses(() => client.GetAsync(" ", Ct));
        await Refuses(() => client.AddSubjectAsync("s", null!, Ct));
        _tx.Requests.Should().HaveCount(1);
    }

    private static async Task Refuses(Func<Task> action) => await action.Should().ThrowAsync<ArgumentException>();

    private static async Task<SsfStreamException> Expect(Func<Task> action, string message) =>
        (await action.Should().ThrowAsync<SsfStreamException>().WithMessage(message)).Which;

    private sealed class Transmitter : HttpMessageHandler
    {
        private readonly Queue<(HttpStatusCode, string)> _answers = [];
        public List<string> Requests { get; } = [];
        public string? ContentType { get; private set; }
        public string? Accept { get; private set; }

        public void Enqueue(string body, HttpStatusCode status = HttpStatusCode.OK) => _answers.Enqueue((status, body));

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add($"{request.Method} {request.RequestUri!.AbsoluteUri} {body}");
            ContentType = request.Content?.Headers.ContentType?.ToString();
            Accept = request.Headers.Accept.ToString();
            var (status, answer) = _answers.Dequeue();
            return new HttpResponseMessage(status) { Content = new StringContent(answer, Encoding.UTF8, "application/json") };
        }
    }
}
