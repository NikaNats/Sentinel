using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sentinel.Security.Abstractions.Replay;

namespace Sentinel.Tests.SSF;

/// <summary>
///     The resumable inbox path (<see cref="ISsfReplayCache" />) and the failure handling around it:
///     checkpoints, resume after a crash, release on failure and retryability reported to the transmitter.
/// </summary>
public sealed class SsfEventProcessorInboxTests
{
    private const string SessionRevokedUri = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

    private const string UserStatusChangedUri =
        "https://schemas.openid.net/secevent/caep/event-type/user-status-changed";

    private readonly MockSessionBlacklistCache _blacklist = MockSessionBlacklistCache.Create();
    private readonly FakeInbox _inbox = new();
    private readonly ThrowingRevocation _revocation = new();
    private readonly MockSsfTokenValidator _validator = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private SsfEventProcessor Create(IJtiReplayCache replay, ISsfTokenValidator? validator = null) =>
        new(validator ?? _validator,
            _blacklist,
            _revocation,
            Options.Create(new SsfProcessingOptions
            {
                MaxEventAgeSeconds = 300,
                AllowedClockSkewSeconds = 60,
                SessionRevocationTtlSeconds = 3600
            }),
            NullLogger<SsfEventProcessor>.Instance,
            replay,
            TimeProvider.System);

    private void GivenEvents(params (string Type, JsonElement Payload)[] events)
    {
        var map = new Dictionary<string, JsonElement>();
        foreach (var (type, payload) in events)
        {
            map[type] = payload;
        }

        _validator.CustomResult = SsfValidationResult.Success(new SsfEventToken(
            "https://idp.sentinel.io",
            DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            $"evt-{Guid.NewGuid():N}",
            "sentinel-api",
            "token-subject",
            map));
    }

    private static JsonElement Sid(string sid) => MockSsfTokenValidator.CreateCaepPayload(new SidPayload(sid));

    private static JsonElement Sub(string sub) => MockSsfTokenValidator.CreateCaepPayload(new SubPayload(sub));

    [Fact]
    public async Task SetThatWasAlreadyCompletedIsAcknowledgedWithoutRepeatingItsEffects()
    {
        GivenEvents((SessionRevokedUri, Sid("s1")));
        _inbox.Cursor = ISsfReplayCache.Completed;

        var result = await Create(_inbox).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeTrue("RFC 8935 section 2 requires the same answer as the first time");
        (await _blacklist.IsBlacklistedAsync("s1", Ct)).Should().BeFalse();
        _inbox.Checkpoints.Should().BeEmpty();
    }

    [Fact]
    public async Task SetThatConflictsWithAnEarlierOneIsRejected()
    {
        GivenEvents((SessionRevokedUri, Sid("s1")));
        _inbox.Cursor = null;

        var result = await Create(_inbox).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeFalse();
        result.IsRetryable.Should().BeFalse();
        result.ErrorCode.Should().Be("invalid_request");
        result.ErrorMessage.Should().Be("SET is expired or its jti was used for a different SET.");
        (await _blacklist.IsBlacklistedAsync("s1", Ct)).Should().BeFalse();
        _inbox.Checkpoints.Should().BeEmpty();
    }

    [Fact]
    public async Task EmptySetIsMarkedCompletedInTheInbox()
    {
        GivenEvents();

        var result = await Create(_inbox).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeTrue();
        _inbox.Checkpoints.Should().Equal((0, false, true));
    }

    [Fact]
    public async Task EveryEventIsCheckpointedAndOnlyTheLastOneCompletesTheSet()
    {
        GivenEvents((SessionRevokedUri, Sid("s1")), (UserStatusChangedUri, Sub("alice")));

        var result = await Create(_inbox).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeTrue();
        _inbox.Checkpoints.Should().Equal((1, false, false), (2, false, true));
        (await _blacklist.IsBlacklistedAsync("s1", Ct)).Should().BeTrue();
        _revocation.Revoked.Should().Equal("alice");
        _inbox.Digests.Should().ContainSingle().Which.Should().HaveLength(64);
    }

    [Fact]
    public async Task ResumedSetSkipsEventsThatWereAlreadyApplied()
    {
        GivenEvents((SessionRevokedUri, Sid("s1")), (UserStatusChangedUri, Sub("alice")));
        _inbox.Cursor = 1;

        var result = await Create(_inbox).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeTrue();
        (await _blacklist.IsBlacklistedAsync("s1", Ct)).Should().BeFalse("the first event was applied before the crash");
        _revocation.Revoked.Should().Equal("alice");
        _inbox.Checkpoints.Should().Equal((2, false, true));
    }

    [Fact]
    public async Task FailedEventReleasesTheInboxAtThatEventAndStopsSoTheRetryResumesThere()
    {
        GivenEvents((UserStatusChangedUri, Sub("alice")), (SessionRevokedUri, Sid("s1")));
        _revocation.Fail = true;

        var result = await Create(_inbox).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeFalse();
        result.IsRetryable.Should().BeTrue();
        _inbox.Checkpoints.Should().Equal((0, true, false));
        (await _blacklist.IsBlacklistedAsync("s1", Ct)).Should().BeFalse("later events wait for the retry");
    }

    [Fact]
    public async Task WithoutAnInboxAFailedSetIsReleasedSoTheRetryIsNotTreatedAsAReplay()
    {
        GivenEvents((UserStatusChangedUri, Sub("alice")));
        _revocation.Fail = true;
        var replay = new ReleasableReplayCache();
        var sut = Create(replay);

        var first = await sut.ProcessAsync("set", Ct);
        _revocation.Fail = false;
        var retry = await sut.ProcessAsync("set", Ct);

        first.IsSuccess.Should().BeFalse();
        first.IsRetryable.Should().BeTrue();
        retry.IsSuccess.Should().BeTrue();
        _revocation.Revoked.Should().Equal("alice");
    }

    [Fact]
    public async Task WhenTheReservationCannotBeReleasedTheFailureIsNotReportedAsRetryable()
    {
        GivenEvents((UserStatusChangedUri, Sub("alice")));
        _revocation.Fail = true;

        var result = await Create(new ReleasableReplayCache { ReleaseThrows = true }).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeFalse();
        result.IsRetryable.Should().BeFalse();
    }

    [Fact]
    public async Task ValidatorCrashIsReportedAsARetryableInternalError()
    {
        var result = await Create(_inbox, new CrashingValidator(new InvalidOperationException("jwks fetch failed")))
            .ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeFalse();
        result.IsRetryable.Should().BeTrue();
        result.ErrorMessage.Should().Be("SSF processing failed due to internal error.");
    }

    [Fact]
    public async Task CancellationIsNotSwallowed()
    {
        var act = () => Create(_inbox, new CrashingValidator(new OperationCanceledException())).ProcessAsync("set", Ct);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task SessionRevokedEventWithANullPayloadFailsInsteadOfBeingAcknowledged()
    {
        using var json = JsonDocument.Parse("null");
        GivenEvents((SessionRevokedUri, json.RootElement.Clone()));

        var result = await Create(new ReleasableReplayCache()).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeFalse();
    }

    [Fact]
    public async Task UnknownEventTypesAreAcknowledgedWithoutSideEffects()
    {
        GivenEvents(("https://schemas.example/secevent/unknown", Sub("alice")));

        var result = await Create(_inbox).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeTrue();
        _revocation.Revoked.Should().BeEmpty();
        _inbox.Checkpoints.Should().Equal((1, false, true));
    }

    [Fact]
    public async Task SessionRevokedWithoutSidOrSubFallsBackToTheTokenSubject()
    {
        using var json = JsonDocument.Parse("{}");
        GivenEvents((SessionRevokedUri, json.RootElement.Clone()));

        var result = await Create(_inbox).ProcessAsync("set", Ct);

        result.IsSuccess.Should().BeTrue();
        _revocation.Revoked.Should().Equal("token-subject");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public async Task BlankSetIsRejectedWithoutTouchingTheInbox(string? set)
    {
        var result = await Create(_inbox).ProcessAsync(set!, Ct);

        result.IsSuccess.Should().BeFalse();
        result.ErrorMessage.Should().Be("SET token is required.");
        _inbox.Begins.Should().Be(0);
    }

    private sealed class FakeInbox : ISsfReplayCache
    {
        public int? Cursor { get; set; } = 0;
        public int Begins { get; private set; }
        public List<string> Digests { get; } = [];
        public List<(int Next, bool Release, bool Completed)> Checkpoints { get; } = [];

        public Task<int?> BeginAsync(string key, string digest, string owner, DateTimeOffset expiry,
            CancellationToken ct)
        {
            Begins++;
            Digests.Add(digest);
            return Task.FromResult(Cursor);
        }

        public Task CheckpointAsync(string key, string owner, int next, bool release, bool completed,
            CancellationToken ct)
        {
            Checkpoints.Add((next, release, completed));
            return Task.CompletedTask;
        }

        public Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("The inbox path must not use the plain replay reservation.");

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class ReleasableReplayCache : IJtiReplayCache
    {
        private readonly HashSet<string> _used = [];
        public bool ReleaseThrows { get; init; }

        public Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) => Task.FromResult(_used.Add(jti));

        public Task<bool> TryReleaseAsync(string jti, CancellationToken cancellationToken = default) =>
            ReleaseThrows
                ? Task.FromException<bool>(new InvalidOperationException("store is down"))
                : Task.FromResult(_used.Remove(jti));

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class ThrowingRevocation : IAuthRevocationService
    {
        public bool Fail { get; set; }
        public List<string> Revoked { get; } = [];

        public Task RevokeAllSessionsAsync(string subject, CancellationToken cancellationToken = default)
        {
            if (Fail)
            {
                throw new InvalidOperationException("identity provider is down");
            }

            Revoked.Add(subject);
            return Task.CompletedTask;
        }
    }

    private sealed class CrashingValidator(Exception error) : ISsfTokenValidator
    {
        public Task<SsfValidationResult> ValidateAsync(string setToken, CancellationToken cancellationToken = default) =>
            Task.FromException<SsfValidationResult>(error);
    }
}
