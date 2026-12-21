using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sentinel.Security.Abstractions.Replay;

namespace Sentinel.Tests.SSF;

/// <summary>
///     Events whose subject is a standard <c>sub_id</c> (RFC 9493, SSF 1.0 section 3), RISC events and host handlers.
/// </summary>
public sealed class SsfStandardSubjectTests
{
    private const string Issuer = "https://tx.example";
    private const string Caep = "https://schemas.openid.net/secevent/caep/event-type/";
    private const string Risc = "https://schemas.openid.net/secevent/risc/event-type/";
    private const string SessionRevoked = Caep + "session-revoked";
    private const string CredentialChange = Caep + "credential-change";
    private const string User = """{"format":"iss_sub","iss":"https://tx.example","sub":"alice"}""";

    private readonly MockSessionBlacklistCache _blacklist = MockSessionBlacklistCache.Create();
    private readonly List<(LogLevel Level, string Message)> _logs = [];
    private readonly MockAuthRevocationService _revocation = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<SecurityResult> Process(string eventType, string? subjectId, string payload = "{}",
        string? sub = null, string[]? trustedIssuers = null, ISsfSubjectResolver? resolver = null,
        params ISsfEventHandler[] handlers)
    {
        var token = new SsfEventToken(Issuer, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), Guid.NewGuid().ToString("N"),
            "api", sub, new Dictionary<string, JsonElement> { [eventType] = JsonElement.Parse(payload) })
        {
            SubjectId = subjectId is null ? null : JsonElement.Parse(subjectId)
        };
        var options = new SsfProcessingOptions();
        foreach (var issuer in trustedIssuers ?? [])
        {
            options.TrustedSubjectIssuers.Add(issuer);
        }

        var processor = new SsfEventProcessor(
            new MockSsfTokenValidator { CustomResult = SsfValidationResult.Success(token) }, _blacklist, _revocation,
            Options.Create(options),
            new ListLogger<SsfEventProcessor>(_logs), new OnceCache(), handlers: handlers, subjectResolver: resolver);
        return await processor.ProcessAsync("set", Ct);
    }

    [Theory]
    [InlineData(SessionRevoked)]
    [InlineData(Caep + "user-status-changed")]
    [InlineData(CredentialChange)]
    [InlineData(Risc + "account-disabled")]
    [InlineData(Risc + "account-purged")]
    [InlineData(Risc + "account-credential-change-required")]
    [InlineData(Risc + "credential-compromise")]
    [InlineData(Risc + "sessions-revoked")]
    public async Task RevokesTheUserNamedBySubId(string eventType)
    {
        (await Process(eventType, User)).IsSuccess.Should().BeTrue();

        _revocation.WasSubjectRevoked("alice").Should().BeTrue();
        _logs.Should().BeEmpty();
    }

    [Theory]
    [InlineData("""{"format":"opaque","id":"alice"}""")]
    [InlineData("""{"format":"complex","user":{"format":"iss_sub","iss":"https://tx.example","sub":"alice"}}""")]
    [InlineData("""{"format":"complex","user":{"format":"opaque","id":"alice"},"session":{"format":"opaque","id":"s"}}""")]
    [InlineData("""{"format":"aliases","identifiers":[{"format":"email","email":"a@b.c"},{"format":"opaque","id":"alice"}]}""")]
    [InlineData("""{"format":"aliases","identifiers":["text",{"format":"aliases","identifiers":[{"format":"opaque","id":"mallory"}]},{"format":"opaque","id":"alice"}]}""")]
    public async Task UnderstandsEveryWayToNameAUser(string subjectId)
    {
        await Process(CredentialChange, subjectId);

        _revocation.WasSubjectRevoked("alice").Should().BeTrue();
        _revocation.RevocationCount.Should().Be(1);
    }

    [Theory]
    [InlineData("""{"format":"opaque","id":"s-1"}""")]
    [InlineData("""{"format":"complex","session":{"format":"opaque","id":"s-1"},"user":{"format":"opaque","id":"alice"}}""")]
    public async Task EndsOnlyTheNamedSession(string subjectId)
    {
        await Process(SessionRevoked, subjectId);

        (await _blacklist.IsBlacklistedAsync("s-1", Ct)).Should().BeTrue();
        _revocation.RevocationCount.Should().Be(0);
    }

    [Theory]
    [InlineData("""{"sid":"payload-session"}""", "payload-session")]
    [InlineData("""{"sub":"bob"}""", null)]
    public async Task PayloadMembersWinOverSubId(string payload, string? session)
    {
        await Process(SessionRevoked, """{"format":"opaque","id":"s-1"}""", payload);

        (await _blacklist.IsBlacklistedAsync("s-1", Ct)).Should().BeFalse();
        (session is not null && await _blacklist.IsBlacklistedAsync(session, Ct)).Should().Be(session is not null);
        _revocation.WasSubjectRevoked("bob").Should().Be(session is null);
    }

    [Theory]
    [InlineData("""{"format":"email","email":"s@x.y"}""")]
    [InlineData("\"not an object\"")]
    public async Task SessionThatCannotBeIdentifiedEndsAllSessionsOfItsUser(string session)
    {
        await Process(SessionRevoked,
            """{"format":"complex","session":SESSION,"user":{"format":"opaque","id":"alice"}}"""
                .Replace("SESSION", session, StringComparison.Ordinal));

        _revocation.WasSubjectRevoked("alice").Should().BeTrue();
        _logs.Should().ContainSingle().Which.Message.Should().Contain("revoking all sessions of its user");
    }

    [Fact]
    public async Task ComplexSubjectWithoutASessionEndsAllSessionsOfItsUserWithoutAWarning()
    {
        await Process(SessionRevoked, """{"format":"complex","user":{"format":"opaque","id":"alice"}}""");

        _revocation.WasSubjectRevoked("alice").Should().BeTrue();
        _logs.Should().BeEmpty();
    }

    [Theory]
    [InlineData("""{"format":"iss_sub","iss":"https://other.example","sub":"alice"}""")]
    [InlineData("""{"format":"iss_sub","iss":"https://other.example"}""")]
    [InlineData("""{"format":"iss_sub","sub":"alice"}""")]
    [InlineData("""{"format":"email","email":"alice@example.com"}""")]
    [InlineData("""{"format":"opaque","id":" "}""")]
    [InlineData("""{"format":"opaque","id":7}""")]
    [InlineData("""{"format":"complex","tenant":{"format":"opaque","id":"t"}}""")]
    [InlineData("""{"format":"complex","user":"alice"}""")]
    [InlineData("""{"format":"aliases"}""")]
    [InlineData("""{"format":"aliases","identifiers":{}}""")]
    [InlineData("""{"format":"aliases","identifiers":[]}""")]
    [InlineData("""{"id":"alice"}""")]
    [InlineData(null)]
    public async Task SubjectThatCannotBeMappedIsAcknowledgedAndReportedLoudly(string? subjectId)
    {
        var result = await Process(CredentialChange, subjectId);

        result.IsSuccess.Should().BeTrue("a retry cannot help");
        _revocation.RevocationCount.Should().Be(0);
        _logs.Should().ContainSingle(l => l.Level == LogLevel.Error).Which.Message.Should().StartWith("NOT APPLIED");
    }

    [Fact]
    public async Task UsesTheSubOfAnotherIssuerOnlyWhenItIsTrusted()
    {
        await Process(CredentialChange, """{"format":"iss_sub","iss":"https://idp.example","sub":"alice"}""",
            trustedIssuers: ["https://idp.example"]);

        _revocation.WasSubjectRevoked("alice").Should().BeTrue();
    }

    [Fact]
    public async Task FallsBackToTheSubClaim()
    {
        await Process(CredentialChange, """{"format":"email","email":"alice@example.com"}""", sub: "alice");

        _revocation.WasSubjectRevoked("alice").Should().BeTrue();
    }

    [Fact]
    public async Task AsksTheHostToResolveOtherSubjects()
    {
        var resolver = new EmailResolver();

        await Process(CredentialChange, """{"format":"email","email":"alice@example.com"}""", resolver: resolver);
        await Process(CredentialChange, """{"format":"email","email":"nobody@example.com"}""", resolver: resolver);

        _revocation.WasSubjectRevoked("alice").Should().BeTrue();
        _revocation.RevocationCount.Should().Be(1);
        _logs.Should().ContainSingle(l => l.Level == LogLevel.Error);
    }

    [Theory]
    [InlineData(SessionRevoked, "null", "The event payload must be a JSON object.")]
    [InlineData(SessionRevoked, "7", "The event payload is malformed.")]
    [InlineData(CredentialChange, "[]", "The event payload is malformed.")]
    public async Task MalformedPayloadIsAPermanentError(string eventType, string payload, string error)
    {
        var result = await Process(eventType, User, payload);

        result.IsSuccess.Should().BeFalse();
        result.IsRetryable.Should().BeFalse();
        result.ErrorCode.Should().Be(SsfErrorCodes.InvalidRequest);
        result.ErrorMessage.Should().Be(error);
        _revocation.RevocationCount.Should().Be(0);
    }

    [Fact]
    public async Task CallsOnlyTheHandlersOfTheEventType()
    {
        var device = new RecordingHandler(Caep + "device-compliance-change");
        var other = new RecordingHandler(Caep + "assurance-level-change");

        (await Process(device.EventType, User, handlers: [device, other])).IsSuccess.Should().BeTrue();

        device.Calls.Should().Be(1);
        other.Calls.Should().Be(0);
        _logs.Should().BeEmpty("a handled event is not unknown");
    }

    [Fact]
    public async Task HandlerRunsAfterTheBuiltInEffectAndItsFailureIsReported()
    {
        var first = new RecordingHandler(CredentialChange)
        {
            Result = SecurityResult.Failure("no") with { ErrorCode = "access_denied" }
        };
        var second = new RecordingHandler(CredentialChange);

        var result = await Process(CredentialChange, User, handlers: [first, second]);

        result.ErrorCode.Should().Be("access_denied");
        result.IsRetryable.Should().BeFalse();
        second.Calls.Should().Be(0);
        _revocation.WasSubjectRevoked("alice").Should().BeTrue();
    }

    [Theory]
    [InlineData("https://schemas.openid.net/secevent/ssf/event-type/stream-updated", 0)]
    [InlineData("https://events.example/custom", 1)]
    public async Task WarnsOnlyAboutUnknownEvents(string eventType, int warnings)
    {
        (await Process(eventType, null)).IsSuccess.Should().BeTrue();

        _logs.Count(l => l.Level == LogLevel.Warning).Should().Be(warnings);
    }

    [Fact]
    public void RejectionsCarryACode()
    {
        SsfValidationResult.Fail("e").ErrorCode.Should().BeNull();
        SsfValidationResult.Fail("e", SsfErrorCodes.InvalidKey).ErrorCode.Should().Be("invalid_key");
    }

    [Theory]
    [InlineData(null, "invalid_request")]
    [InlineData("invalid_key", "invalid_key")]
    public async Task PassesTheValidatorCodeOn(string? code, string expected)
    {
        var processor = new SsfEventProcessor(
            new MockSsfTokenValidator { CustomResult = code is null ? SsfValidationResult.Fail("x") : SsfValidationResult.Fail("x", code) },
            _blacklist, _revocation, Options.Create(new SsfProcessingOptions()),
            new ListLogger<SsfEventProcessor>(_logs), new OnceCache());

        (await processor.ProcessAsync("set", Ct)).ErrorCode.Should().Be(expected);
    }

    private sealed class EmailResolver : ISsfSubjectResolver
    {
        public ValueTask<string?> ResolveAsync(JsonElement subjectId, SsfEventToken token,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult<string?>(
                subjectId.GetProperty("email").GetString() == "alice@example.com" ? "alice" : " ");
    }

    private sealed class RecordingHandler(string eventType) : ISsfEventHandler
    {
        public int Calls { get; private set; }
        public SecurityResult Result { get; init; } = SecurityResult.CreateSuccess();
        public string EventType => eventType;

        public Task<SecurityResult> HandleAsync(JsonElement payload, SsfEventToken token,
            CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(Result);
        }
    }

    private sealed class OnceCache : IJtiReplayCache
    {
        private readonly HashSet<string> _used = [];

        public Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) => Task.FromResult(_used.Add(jti));

        public Task<bool> TryReleaseAsync(string jti, CancellationToken cancellationToken = default) =>
            Task.FromResult(_used.Remove(jti));

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}

internal sealed class ListLogger<T>(List<(LogLevel Level, string Message)> entries) : ILogger<T>
{
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter) => entries.Add((logLevel, formatter(state, exception)));
}
