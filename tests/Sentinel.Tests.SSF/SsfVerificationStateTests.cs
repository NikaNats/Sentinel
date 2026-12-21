using System.Buffers.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Sentinel.Tests.SSF;

public sealed class SsfVerificationStateTests
{
    private readonly List<(LogLevel Level, string Message)> _logs = [];
    private readonly SsfVerificationState _state = new("secret");

    [Fact]
    public void AcceptsItsOwnStateOnAnyReplicaAndOnlyForItsStream()
    {
        var state = _state.Create("stream-1");

        new SsfVerificationState("secret").IsValid(state, "stream-1").Should().BeTrue();
        _state.IsValid(state, "stream-2").Should().BeFalse();
        _state.IsValid(state, null).Should().BeFalse();
        new SsfVerificationState("other").IsValid(state, "stream-1").Should().BeFalse();
        _state.Create("stream-1").Should().NotBe(state, "each request has its own nonce");
        Base64Url.DecodeFromChars(state).Take(16).Should().Contain(b => b != 0);
    }

    [Fact]
    public void RejectsEveryChangedByte()
    {
        var bytes = Base64Url.DecodeFromChars(_state.Create("s"));
        bytes.Should().HaveCount(48);
        for (var i = 0; i < bytes.Length; i++)
        {
            bytes[i] ^= 1;
            _state.IsValid(Base64Url.EncodeToString(bytes), "s").Should().BeFalse();
            bytes[i] ^= 1;
        }

        _state.IsValid(Base64Url.EncodeToString(bytes), "s").Should().BeTrue();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    public void RejectsMalformedState(string? state) => _state.IsValid(state, "s").Should().BeFalse();

    [Fact]
    public void RequiresASecretAndAStream()
    {
        ((Action)(() => _ = new SsfVerificationState(" "))).Should().Throw<ArgumentException>();
        ((Action)(() => _state.Create(" "))).Should().Throw<ArgumentException>();
    }

    [Fact]
    public async Task HandlerAcceptsAnswersToItsRequestsAndUnsolicitedEvents()
    {
        (await Handle($$"""{"state":"{{_state.Create("s")}}"}""", "s")).IsSuccess.Should().BeTrue();
        (await Handle("{}", "s")).IsSuccess.Should().BeTrue();
        (await Handle("null", null)).IsSuccess.Should().BeTrue();
        _logs.Should().BeEmpty();
    }

    [Theory]
    [InlineData("""{"state":"forged"}""", "s")]
    [InlineData("""{"state":7}""", "s")]
    [InlineData("""{"state":null}""", "s")]
    public async Task HandlerRejectsAForeignState(string payload, string stream)
    {
        var result = await Handle(payload, stream);

        result.IsSuccess.Should().BeFalse();
        result.IsRetryable.Should().BeFalse();
        result.ErrorCode.Should().Be("invalid_state");
        result.ErrorMessage.Should().Be("The state was not issued for this stream.");
        _logs.Should().ContainSingle().Which.Level.Should().Be(LogLevel.Warning);
    }

    [Theory]
    [InlineData("other")]
    [InlineData(null)]
    public async Task HandlerRejectsAStateFromAnotherStream(string? stream) =>
        (await Handle($$"""{"state":"{{_state.Create("s")}}"}""", stream)).ErrorCode.Should().Be("invalid_state");

    private Task<SecurityResult> Handle(string payload, string? stream)
    {
        var handler = new SsfVerificationEventHandler(_state, new ListLogger<SsfVerificationEventHandler>(_logs));
        handler.EventType.Should().Be("https://schemas.openid.net/secevent/ssf/event-type/verification");
        var token = new SsfEventToken("https://tx.example", 0, "j", "a", null, new Dictionary<string, JsonElement>())
        {
            SubjectId = stream is null ? null : JsonElement.Parse($$"""{"format":"opaque","id":"{{stream}}"}""")
        };
        return handler.HandleAsync(JsonElement.Parse(payload), token, TestContext.Current.CancellationToken);
    }
}
