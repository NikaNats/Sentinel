using Microsoft.Extensions.Options;
using Sentinel.Domain.Auth.Rar;

namespace Sentinel.RAR;

/// <summary>
///     High-assurance financial authorization matcher.
///     Matches financial transaction authorization constraints against request payloads.
///     Supports transaction ID, amount, currency and destination account per RFC 9396.
/// </summary>
public sealed class FinancialAuthorizationMatcher : IAuthorizationDetailMatcher
{
    /// <summary>Sentinel's canonical financial transfer type (primary).</summary>
    private const string FinancialTransferType = "urn:sentinel:finance:transfer";

    private readonly ILogger<FinancialAuthorizationMatcher> _logger;

    /// <summary>
    ///     Initializes a new instance of the FinancialAuthorizationMatcher.
    /// </summary>
    /// <param name="options">Configuration for RAR validation (from DI).</param>
    /// <param name="logger">Logger for diagnostic messages.</param>
    /// <remarks>
    ///     ✅ FIX: Strict DI injection via IOptions{RarValidationOptions}.
    ///     Replaces the anti-pattern of nullable options with hard DI guarantees.
    /// </remarks>
    public FinancialAuthorizationMatcher(
        IOptions<RarValidationOptions> options,
        ILogger<FinancialAuthorizationMatcher> logger)
    {
        _ = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    ///     Matches financial authorization constraints against a request payload.
    /// </summary>
    public bool Matches(AuthorizationDetail detail, JsonElement payload, RarValidationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (detail is null || detail.Type != FinancialTransferType || payload.ValueKind != JsonValueKind.Object ||
            string.IsNullOrWhiteSpace(detail.TransactionId) || detail.Amount is not > 0 ||
            detail.Currency is not { Length: 3 } || !detail.Currency.All(char.IsAsciiLetterUpper) ||
            string.IsNullOrWhiteSpace(detail.DestinationAccount))
        {
            _logger.LogWarning("Incomplete or invalid financial authorization detail");
            return false;
        }

        // Signed transfer amounts are exact. A configurable tolerance could authorize an overpayment.
        return TryGetPayloadString(payload, "transactionId", out var transactionId) &&
               transactionId == detail.TransactionId &&
               payload.TryGetProperty("amount", out var amount) && amount.ValueKind == JsonValueKind.Number &&
               amount.TryGetDecimal(out var value) && value == detail.Amount &&
               TryGetPayloadString(payload, "currency", out var currency) && currency == detail.Currency &&
               TryGetPayloadString(payload, "destinationAccount", out var destination) &&
               destination == detail.DestinationAccount;
    }

    /// <summary>
    ///     Gets the support weight for authorization detail types.
    /// </summary>
    /// <remarks>
    ///     Returns high weight for known financial transfer types, 0 for unsupported types.
    ///     Used by RarValidator to route to the most specific matcher implementation.
    ///     ✅ FIX: Only returns non-zero for Sentinel's canonical type.
    ///     Placeholder RFC example URIs are rejected (production safety).
    /// </remarks>
    public int GetSupportWeight(string detailType)
    {
        if (string.IsNullOrWhiteSpace(detailType))
        {
            return 0;
        }

        // ✅ FIX: Only support Sentinel's canonical type, reject RFC placeholders
        return detailType switch
        {
            FinancialTransferType => 100, // Highest priority for Sentinel's type
            _ => 0 // Not supported (including RFC examples)
        };
    }

    /// <summary>
    ///     Extracts a string value from the payload JSON object.
    /// </summary>
    private static bool TryGetPayloadString(
        JsonElement payload,
        string propertyName,
        [NotNullWhen(true)] out string? value)
    {
        value = null;

        if (!payload.TryGetProperty(propertyName, out var element) || element.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = element.GetString();
        return !string.IsNullOrWhiteSpace(value);
    }
}
