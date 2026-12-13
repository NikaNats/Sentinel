using System.Text.Json;
using FluentAssertions;
using FsCheck;
using FsCheck.FSharp;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Sentinel.Domain.Auth.Rar;
using Sentinel.RAR;
using Sentinel.Tests.Shared;

namespace Sentinel.Tests.Security;

public sealed class RarPropertyTests
{
    private readonly RarValidator _validator;

    public RarPropertyTests()
    {
        var options = Options.Create(new RarValidationOptions
        {
            MonetaryPrecisionTolerance = 0.0001m,
            CaseSensitiveComparison = false
        });

        var matcher = new FinancialAuthorizationMatcher(options, NullLogger<FinancialAuthorizationMatcher>.Instance);
        _validator = new RarValidator([matcher], options, NullLogger<RarValidator>.Instance);
    }

    [Fact]
    public void InvariantPayloadMustMatchSignedDetail()
    {
        foreach (var _ in Enumerable.Range(0, 400))
        {
            // FsCheck v3 fix: Use the lowercase ArbMap.defaults static property
            var txnId = "txn-" + Gen.Sample(1, 1, ArbMap.defaults.ArbFor<NonEmptyString>().Generator).Single().Get;
            var amountCents = Gen.Sample(1, 1, ArbMap.defaults.ArbFor<PositiveInt>().Generator).Single();
            const string currency = "USD";
            var amount = amountCents.Item / 100m;

            var detail = new AuthorizationDetail(
                "urn:sentinel:finance:transfer",
                TransactionId: txnId,
                Amount: amount,
                Currency: currency, DestinationAccount: "acc-1");

            var payload = JsonSerializer.Serialize(
                new RarTransferPayload(txnId, amount, currency, "acc-1"),
                TestJsonContext.Default.RarTransferPayload);

            var result = _validator.Validate(detail, payload);
            result.IsValid.Should().BeTrue();
        }
    }

    [Fact]
    public void FinancialTransferRequiresEverySignedFieldAndMatchingDestination()
    {
        var detail = new AuthorizationDetail("urn:sentinel:finance:transfer", TransactionId: "tx",
            Amount: 2m, Currency: "USD", DestinationAccount: "acc-1");
        const string payload = """{"transactionId":"tx","amount":2,"currency":"USD","destinationAccount":"acc-1"}""";
        _validator.Validate(detail, payload).IsValid.Should().BeTrue();
        _validator.Validate(detail with { TransactionId = null }, payload).IsValid.Should().BeFalse();
        _validator.Validate(detail with { Amount = null }, payload).IsValid.Should().BeFalse();
        _validator.Validate(detail with { Currency = null }, payload).IsValid.Should().BeFalse();
        _validator.Validate(detail with { DestinationAccount = null }, payload).IsValid.Should().BeFalse();
        _validator.Validate(detail with { DestinationAccount = "acc-2" }, payload).IsValid.Should().BeFalse();
        _validator.Validate(detail with { Amount = 2.00001m }, payload).IsValid.Should().BeFalse();
        _validator.Validate(detail, """{"transactionId":"tx","amount":2,"currency":"USD"}""").IsValid.Should().BeFalse();
    }

    [Fact]
    public void InvariantModifiedAmountMustBeRejected()
    {
        foreach (var _ in Enumerable.Range(0, 400))
        {
            // FsCheck v3 fix: Use the lowercase ArbMap.defaults static property
            var txnId = "txn-" + Gen.Sample(1, 1, ArbMap.defaults.ArbFor<NonEmptyString>().Generator).Single().Get;
            var amountCents = Gen.Sample(1, 1, ArbMap.defaults.ArbFor<PositiveInt>().Generator).Single();
            var deltaCents = Gen.Sample(1, 1, ArbMap.defaults.ArbFor<PositiveInt>().Generator).Single();
            const string currency = "USD";
            var amount = amountCents.Item / 100m;
            var tamperedAmount = amount + deltaCents.Item / 100m;

            var detail = new AuthorizationDetail(
                "urn:sentinel:finance:transfer",
                TransactionId: txnId,
                Amount: amount,
                Currency: currency, DestinationAccount: "acc-1");

            var payload = JsonSerializer.Serialize(
                new RarTransferPayload(txnId, tamperedAmount, currency, "acc-1"),
                TestJsonContext.Default.RarTransferPayload);

            var result = _validator.Validate(detail, payload);
            result.IsValid.Should().BeFalse();
        }
    }

    [Fact]
    public void Validate_MalformedPayload_ReturnsFailure()
    {
        var detail = new AuthorizationDetail(
            "urn:sentinel:finance:transfer",
            TransactionId: "txn-1",
            Amount: 10m,
            Currency: "USD", DestinationAccount: "acc-1");

        var result = _validator.Validate(detail, "{invalid-json");

        result.IsValid.Should().BeFalse();
        result.Error.Should().NotBeNullOrWhiteSpace();
    }
}
