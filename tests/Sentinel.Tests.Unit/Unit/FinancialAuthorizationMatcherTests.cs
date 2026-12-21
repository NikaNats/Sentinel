using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Sentinel.Domain.Auth.Rar;
using Sentinel.RAR;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>A transfer is authorized only when every signed field matches the request exactly.</summary>
public sealed class FinancialAuthorizationMatcherTests
{
    private const string Type = "urn:sentinel:finance:transfer";
    private static readonly RarValidationOptions Options = new();

    private static readonly AuthorizationDetail Signed = new(Type, TransactionId: "tx-1", Amount: 100.50m,
        Currency: "EUR", DestinationAccount: "GE00TB0000000000000001");

    private readonly FinancialAuthorizationMatcher _sut = new(
        Microsoft.Extensions.Options.Options.Create(Options), NullLogger<FinancialAuthorizationMatcher>.Instance);

    [Fact]
    public void ExactPayload_Matches() =>
        Match(Signed, Payload()).Should().BeTrue();

    [Fact]
    public void NumericallyEqualAmount_Matches() =>
        Match(Signed, Payload(amount: "100.5000")).Should().BeTrue();

    [Theory]
    [InlineData("100.51")] // overpayment by one cent
    [InlineData("100.5001")] // inside the old tolerance window
    [InlineData("-100.50")]
    [InlineData("\"100.50\"")] // string instead of number
    [InlineData("1e400")] // not representable as decimal
    public void DifferentOrMalformedAmount_DoesNotMatch(string amount) =>
        Match(Signed, Payload(amount: amount)).Should().BeFalse();

    [Theory]
    [InlineData("transactionId", "\"tx-2\"")]
    [InlineData("transactionId", "\" \"")]
    [InlineData("transactionId", "1")]
    [InlineData("currency", "\"USD\"")]
    [InlineData("currency", "\"eur\"")]
    [InlineData("destinationAccount", "\"GE00TB0000000000000002\"")]
    public void AnyOtherChangedField_DoesNotMatch(string field, string json)
    {
        var payload = Payload().Replace(
            field switch
            {
                "transactionId" => "\"transactionId\":\"tx-1\"",
                "currency" => "\"currency\":\"EUR\"",
                _ => "\"destinationAccount\":\"GE00TB0000000000000001\""
            },
            $"\"{field}\":{json}", StringComparison.Ordinal);

        Match(Signed, payload).Should().BeFalse();
    }

    [Theory]
    [InlineData("transactionId")]
    [InlineData("amount")]
    [InlineData("currency")]
    [InlineData("destinationAccount")]
    public void MissingField_DoesNotMatch(string field)
    {
        using var doc = JsonDocument.Parse(Payload());
        var remaining = doc.RootElement.EnumerateObject().Where(p => p.Name != field)
            .Select(p => $"\"{p.Name}\":{p.Value.GetRawText()}");

        Match(Signed, "{" + string.Join(',', remaining) + "}").Should().BeFalse();
    }

    [Fact]
    public void NonObjectPayload_DoesNotMatch() =>
        Match(Signed, "[]").Should().BeFalse();

    public static TheoryData<AuthorizationDetail?> IncompleteDetails => new()
    {
        (AuthorizationDetail?)null,
        Signed with { Type = "urn:other" },
        Signed with { TransactionId = " " },
        Signed with { Amount = null },
        Signed with { Amount = 0m },
        Signed with { Amount = -1m },
        Signed with { Currency = null },
        Signed with { Currency = "EURO" },
        Signed with { Currency = "eur" },
        Signed with { Currency = "E1R" },
        Signed with { DestinationAccount = "" }
    };

    [Theory]
    [MemberData(nameof(IncompleteDetails))]
    public void IncompleteOrInvalidSignedDetail_NeverMatches(AuthorizationDetail? detail) =>
        Match(detail!, Payload()).Should().BeFalse();

    [Fact]
    public void NullOptions_Throws()
    {
        using var doc = JsonDocument.Parse(Payload());
        var payload = doc.RootElement.Clone();

        var act = () => _sut.Matches(Signed, payload, null!);

        act.Should().Throw<ArgumentNullException>();
    }

    [Theory]
    [InlineData(Type, 100)]
    [InlineData("urn:example:payment", 0)]
    [InlineData("URN:SENTINEL:FINANCE:TRANSFER", 0)]
    [InlineData(" ", 0)]
    [InlineData(null, 0)]
    public void SupportWeight_IsNonZeroOnlyForTheCanonicalType(string? type, int expected) =>
        _sut.GetSupportWeight(type!).Should().Be(expected);

    [Fact]
    public void Constructor_RejectsNullDependencies()
    {
        var noOptions = () => new FinancialAuthorizationMatcher(null!, NullLogger<FinancialAuthorizationMatcher>.Instance);
        var noLogger = () => new FinancialAuthorizationMatcher(Microsoft.Extensions.Options.Options.Create(Options), null!);

        noOptions.Should().Throw<ArgumentNullException>();
        noLogger.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void ThroughTheValidator_AnOverpaymentIsRejected()
    {
        var validator = new RarValidator([_sut], Microsoft.Extensions.Options.Options.Create(Options),
            NullLogger<RarValidator>.Instance);

        validator.Validate(Signed, Payload()).IsValid.Should().BeTrue();
        validator.Validate(Signed, Payload(amount: "1000.50")).IsValid.Should().BeFalse();
        validator.Validate(Signed with { Type = "urn:unknown" }, Payload()).Error.Should().Contain("Unsupported");
        validator.Validate(null!, Payload()).IsValid.Should().BeFalse();
        validator.ValidateByType([Signed], Type, Payload()).IsValid.Should().BeTrue();
        validator.ValidateByType([Signed], " ", Payload()).IsValid.Should().BeFalse();
        validator.ValidateByType([Signed], Type, " ").IsValid.Should().BeFalse();
        validator.ValidateByType([], Type, Payload()).IsValid.Should().BeFalse();
        validator.ValidateByType([Signed], "urn:missing", Payload()).Error.Should().Contain("No authorization detail");
    }

    private bool Match(AuthorizationDetail detail, string payloadJson)
    {
        using var doc = JsonDocument.Parse(payloadJson);
        return _sut.Matches(detail, doc.RootElement, Options);
    }

    private static string Payload(string amount = "100.50") =>
        "{\"transactionId\":\"tx-1\",\"amount\":" + amount +
        ",\"currency\":\"EUR\",\"destinationAccount\":\"GE00TB0000000000000001\"}";
}
