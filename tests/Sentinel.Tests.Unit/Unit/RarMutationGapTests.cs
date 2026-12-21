using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Sentinel.Domain.Auth.Rar;
using Sentinel.RAR;
using MsOptions = Microsoft.Extensions.Options.Options;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     Boundary and message checks for RAR extraction, matching and routing. Each case pins one
///     decision in the source, so a changed comparison or message fails a test.
/// </summary>
public sealed class RarMutationGapTests
{
    private const string Type = "urn:sentinel:finance:transfer";

    private static readonly AuthorizationDetail Signed = new(Type, TransactionId: "tx-1", Amount: 100.50m,
        Currency: "EUR", DestinationAccount: "GE00TB0000000000000001");

    private static string Payload(string amount = "100.50", string currency = "EUR") =>
        "{\"transactionId\":\"tx-1\",\"amount\":" + amount +
        ",\"currency\":\"" + currency + "\",\"destinationAccount\":\"GE00TB0000000000000001\"}";

    private static FinancialAuthorizationMatcher Matcher() =>
        new(MsOptions.Create(new RarValidationOptions()), NullLogger<FinancialAuthorizationMatcher>.Instance);

    private static RarValidator Validator(RarValidationOptions? options = null,
        params IAuthorizationDetailMatcher[] matchers) =>
        new(matchers.Length == 0 ? [Matcher()] : matchers, MsOptions.Create(options ?? new RarValidationOptions()),
            NullLogger<RarValidator>.Instance);

    private static bool Match(AuthorizationDetail detail, string payload)
    {
        using var doc = JsonDocument.Parse(payload);
        return Matcher().Matches(detail, doc.RootElement, new RarValidationOptions());
    }

    [Fact]
    public void ZeroSignedAmount_IsRejectedEvenWhenThePayloadAgrees() =>
        Match(Signed with { Amount = 0m }, Payload("0")).Should().BeFalse();

    [Fact]
    public void SmallestPositiveSignedAmount_IsAccepted() =>
        Match(Signed with { Amount = 0.01m }, Payload("0.01")).Should().BeTrue();

    [Theory]
    [InlineData("UsD")]
    [InlineData("usd")]
    [InlineData("US1")]
    public void SignedCurrencyMustBeThreeUppercaseLetters(string currency) =>
        Match(Signed with { Currency = currency }, Payload(currency: currency)).Should().BeFalse();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("urn:unknown")]
    public void UnknownOrBlankTypes_HaveNoSupportWeight(string? type) =>
        Matcher().GetSupportWeight(type!).Should().Be(0);

    [Fact]
    public void NullJsonClaim_IsReportedAsNotAnArray()
    {
        var result = Extractor().Extract("null");

        result.IsValid.Should().BeFalse();
        result.Error.Should().Be("Authorization details must be a JSON array.");
    }

    [Fact]
    public void ExactlyTheMaximumNumberOfDetails_IsAccepted()
    {
        var json = "[" + string.Join(",", Enumerable.Repeat("{\"type\":\"t\"}", 2)) + "]";

        var result = Extractor(2).Extract(json);

        result.IsValid.Should().BeTrue(result.Error);
        result.Details.Should().HaveCount(2);
    }

    [Fact]
    public void OneDetailOverTheMaximum_IsRejectedWithTheLimitInTheMessage()
    {
        var json = "[" + string.Join(",", Enumerable.Repeat("{\"type\":\"t\"}", 3)) + "]";

        var result = Extractor(2).Extract(json);

        result.IsValid.Should().BeFalse();
        result.Error.Should().Be("Authorization details exceed maximum count (2).");
    }

    [Fact]
    public void HighestWeightMatcher_WinsWhateverTheRegistrationOrder()
    {
        var low = new StubMatcher(10, false);
        var high = new StubMatcher(100, true);

        Validator(null, low, high).Validate(Signed, "{}").IsValid.Should().BeTrue();
        Validator(null, high, low).Validate(Signed, "{}").IsValid.Should().BeTrue();
        low.Calls.Should().Be(0);
        high.Calls.Should().Be(2);
    }

    [Fact]
    public void ValidatorMessages_AreStable()
    {
        var validator = Validator();

        validator.Validate(null!, Payload()).Error.Should().Be("Authorization detail is required.");
        validator.Validate(Signed, " ").Error.Should().Be("Request payload is required.");
        validator.Validate(Signed with { Type = "urn:x" }, Payload()).Error
            .Should().Be("Unsupported authorization detail type: urn:x");
        validator.Validate(Signed, Payload("1")).Error
            .Should().Be("Request payload violates signed authorization constraints.");
        validator.Validate(Signed, "{").Error.Should().Be("Request payload is not valid JSON.");
        validator.ValidateByType(null!, Type, Payload()).Error.Should().Be("Authorization details are required.");
        validator.ValidateByType([], Type, Payload()).Error.Should().Be("Authorization details are required.");
        validator.ValidateByType([Signed], " ", Payload()).Error
            .Should().Be("Authorization detail type is required.");
        validator.ValidateByType([Signed], Type, " ").Error.Should().Be("Request payload is required.");
        validator.ValidateByType([Signed], "urn:missing", Payload()).Error
            .Should().Be("No authorization detail found for type 'urn:missing'.");
    }

    [Fact]
    public void TypeLookup_IsCaseInsensitiveByDefault()
    {
        var result = Validator().ValidateByType([Signed], Type.ToUpperInvariant(), Payload());

        result.IsValid.Should().BeTrue(result.Error);
    }

    [Fact]
    public void TypeLookup_HonoursCaseSensitiveComparison()
    {
        var result = Validator(new RarValidationOptions { CaseSensitiveComparison = true })
            .ValidateByType([Signed], Type.ToUpperInvariant(), Payload());

        result.Error.Should().Be($"No authorization detail found for type '{Type.ToUpperInvariant()}'.");
    }

    private static RarExtractor Extractor(int max = 100) =>
        new(MsOptions.Create(new RarValidationOptions { MaxAuthorizationDetailsCount = max }),
            NullLogger<RarExtractor>.Instance);

    private sealed class StubMatcher(int weight, bool result) : IAuthorizationDetailMatcher
    {
        public int Calls { get; private set; }

        public bool Matches(AuthorizationDetail detail, JsonElement payload, RarValidationOptions options)
        {
            Calls++;
            return result;
        }

        public int GetSupportWeight(string detailType) => weight;
    }
}
