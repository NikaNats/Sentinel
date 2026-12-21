using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sentinel.Security.Abstractions.Replay;

namespace Sentinel.Tests.SSF;

/// <summary>
///     Boundaries, error codes and subject fallbacks of <see cref="SsfEventProcessor" />.
///     These close the gaps that mutation testing found in the main suite.
/// </summary>
public sealed class SsfEventProcessorEdgeTests
{
    private const string SessionRevokedUri = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    private const string UserStatusChangedUri = "https://schemas.openid.net/secevent/caep/event-type/user-status-changed";
    private const string CredentialChangeUri = "https://schemas.openid.net/secevent/caep/event-type/credential-change";
    private const int MaxAge = 300;
    private const int Skew = 60;

    // Far from the real clock, so a processor that ignored the injected time provider would reject every token.
    private static readonly DateTimeOffset Now = new(2030, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private ISessionBlacklistCache _blacklist = MockSessionBlacklistCache.Create();
    private readonly TrackingReplayCache _replay = new();
    private readonly MockAuthRevocationService _revocation = new();
    private readonly MockSsfTokenValidator _validator = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private SsfEventProcessor Create(IJtiReplayCache? replay = null) =>
        new(_validator, _blacklist, _revocation,
            Options.Create(new SsfProcessingOptions
            {
                MaxEventAgeSeconds = MaxAge,
                AllowedClockSkewSeconds = Skew,
                SessionRevocationTtlSeconds = 3600
            }),
            NullLogger<SsfEventProcessor>.Instance, replay ?? _replay, new FixedTime(Now));

    private static SsfEventToken Token(Dictionary<string, JsonElement>? events = null, string? sub = "token-sub",
        DateTimeOffset? issuedAt = null, string issuer = "https://idp.example", string? jti = null) =>
        new(issuer, (issuedAt ?? Now).ToUnixTimeSeconds(), jti ?? $"evt-{Guid.NewGuid():N}", "api", sub,
            events ?? []);

    private static JsonElement Json(string json) => JsonElement.Parse(json);

    private void Returns(SsfEventToken token) => _validator.CustomResult = SsfValidationResult.Success(token);

    [Fact]
    public async Task UsesTheInjectedTimeProvider()
    {
        Returns(Token());

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task RejectsAValidResultWithoutAToken()
    {
        _validator.CustomResult = new SsfValidationResult(true, null, null);

        var result = await Create().ProcessAsync("set", Ct);

        result.ErrorMessage.Should().Be("SET token validation failed.");
    }

    [Fact]
    public async Task RejectsAnInvalidResultEvenWithAToken_AndKeepsTheValidatorError()
    {
        _validator.CustomResult = new SsfValidationResult(false, Token(), "bad_signature");

        var result = await Create().ProcessAsync("set", Ct);

        result.ErrorMessage.Should().Be("bad_signature");
    }

    [Theory]
    [InlineData(-(MaxAge + Skew))]
    [InlineData(Skew)]
    public async Task AcceptsTokensExactlyOnTheAgeBoundaries(int offsetSeconds)
    {
        Returns(Token(issuedAt: Now.AddSeconds(offsetSeconds)));

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();
    }

    [Theory]
    [InlineData(-(MaxAge + Skew) - 1)]
    [InlineData(Skew + 1)]
    public async Task RejectsTokensJustOutsideTheAgeBoundaries(int offsetSeconds)
    {
        Returns(Token(issuedAt: Now.AddSeconds(offsetSeconds)));

        var result = await Create().ProcessAsync("set", Ct);

        result.ErrorMessage.Should().Be("SET token is stale or violates clock skew boundaries.");
    }

    [Theory]
    [InlineData("", "jti-1")]
    [InlineData("https://idp.example", " ")]
    public async Task RequiresIssuerAndJti(string issuer, string jti)
    {
        Returns(Token(issuer: issuer, jti: jti));

        var result = await Create().ProcessAsync("set", Ct);

        result.ErrorMessage.Should().Be("SET issuer and jti are required.");
    }

    [Fact]
    public async Task AcknowledgesARepeatedSet()
    {
        var token = Token();
        Returns(token);
        var processor = Create();
        (await processor.ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        var replay = await processor.ProcessAsync("set", Ct);

        replay.IsSuccess.Should().BeTrue("RFC 8935 section 2 requires the same answer as the first time");
    }

    [Fact]
    public async Task DoesNotReleaseTheReservation_WhenEveryEventSucceeds()
    {
        Returns(Token(new Dictionary<string, JsonElement> { [SessionRevokedUri] = Json("""{"sid":"s-1"}""") }));

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        _replay.Releases.Should().Be(0);
    }

    [Fact]
    public async Task ReportsInfrastructureFailures_WithTheSanitizedMessage()
    {
        _blacklist = new FailingBlacklist();
        Returns(Token(new Dictionary<string, JsonElement> { [SessionRevokedUri] = Json("""{"sid":"s-1"}""") }));

        var result = await Create().ProcessAsync("set", Ct);

        result.ErrorMessage.Should().Be("One or more events failed to process due to infrastructure errors.");
        _replay.Releases.Should().Be(1);
    }

    [Fact]
    public async Task PassesARandomOwnerToTheInbox()
    {
        var inbox = new OwnerInbox();
        Returns(Token());

        (await Create(inbox).ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        inbox.Owner.Should().MatchRegex("^[0-9a-f]{32}$");
    }

    [Fact]
    public async Task SessionRevoked_WithoutSid_PrefersThePayloadSubject()
    {
        Returns(Token(new Dictionary<string, JsonElement> { [SessionRevokedUri] = Json("""{"sub":"payload-sub"}""") }));

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        _revocation.WasSubjectRevoked("payload-sub").Should().BeTrue();
        _revocation.WasSubjectRevoked("token-sub").Should().BeFalse();
    }

    [Fact]
    public async Task SessionRevoked_UsesThePayloadSubject_WhenTheTokenHasNone()
    {
        Returns(Token(new Dictionary<string, JsonElement> { [SessionRevokedUri] = Json("""{"sub":"payload-sub"}""") },
            sub: null));

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        _revocation.WasSubjectRevoked("payload-sub").Should().BeTrue();
    }

    [Fact]
    public async Task SessionRevoked_WithoutSidOrPayloadSubject_FallsBackToTheTokenSubject()
    {
        Returns(Token(new Dictionary<string, JsonElement> { [SessionRevokedUri] = Json("{}") }));

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        _revocation.WasSubjectRevoked("token-sub").Should().BeTrue();
    }

    [Theory]
    [InlineData(UserStatusChangedUri)]
    [InlineData(CredentialChangeUri)]
    public async Task SubjectEvents_PreferThePayloadSubject(string eventType)
    {
        Returns(Token(new Dictionary<string, JsonElement> { [eventType] = Json("""{"sub":"payload-sub"}""") }));

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        _revocation.WasSubjectRevoked("payload-sub").Should().BeTrue();
        _revocation.RevocationCount.Should().Be(1);
    }

    [Theory]
    [InlineData(UserStatusChangedUri)]
    [InlineData(CredentialChangeUri)]
    public async Task SubjectEvents_FallBackToTheTokenSubject(string eventType)
    {
        Returns(Token(new Dictionary<string, JsonElement> { [eventType] = Json("{}") }));

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        _revocation.WasSubjectRevoked("token-sub").Should().BeTrue();
    }

    [Theory]
    [InlineData(UserStatusChangedUri)]
    [InlineData(CredentialChangeUri)]
    public async Task SubjectEvents_RevokeNothing_WithoutAnySubject(string eventType)
    {
        Returns(Token(new Dictionary<string, JsonElement> { [eventType] = Json("""{"sub":" "}""") }, sub: null));

        (await Create().ProcessAsync("set", Ct)).IsSuccess.Should().BeTrue();

        _revocation.RevocationCount.Should().Be(0);
    }

    private sealed class FailingBlacklist : ISessionBlacklistCache
    {
        public Task BlacklistSessionAsync(string sessionId, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) =>
            Task.FromException(new InvalidOperationException("redis 10.0.0.5 down"));

        public Task<bool> IsBlacklistedAsync(string sessionId, CancellationToken cancellationToken = default) =>
            Task.FromResult(false);

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class TrackingReplayCache : IJtiReplayCache
    {
        private readonly HashSet<string> _used = [];
        public int Releases { get; private set; }

        public Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) => Task.FromResult(_used.Add(jti));

        public Task<bool> TryReleaseAsync(string jti, CancellationToken cancellationToken = default)
        {
            Releases++;
            return Task.FromResult(_used.Remove(jti));
        }

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class OwnerInbox : ISsfReplayCache
    {
        public string? Owner { get; private set; }

        public Task<int?> BeginAsync(string key, string digest, string owner, DateTimeOffset expiry,
            CancellationToken ct)
        {
            Owner = owner;
            return Task.FromResult<int?>(0);
        }

        public Task CheckpointAsync(string key, string owner, int next, bool release, bool completed,
            CancellationToken ct) => Task.CompletedTask;

        public Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) => Task.FromResult(true);

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
