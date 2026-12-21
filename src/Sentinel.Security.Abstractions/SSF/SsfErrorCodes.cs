namespace Sentinel.Security.Abstractions.SSF;

/// <summary>
///     Security Event Token error codes reported in the <c>err</c> member of a rejected delivery
///     (RFC 8935 section 2.4 and SSF 1.0 section 8.1.4.1).
/// </summary>
public static class SsfErrorCodes
{
    /// <summary>The request body cannot be parsed as a SET, or the event payload does not conform to its definition.</summary>
    public const string InvalidRequest = "invalid_request";

    /// <summary>The signing key is unknown, or the signature does not verify with it.</summary>
    public const string InvalidKey = "invalid_key";

    /// <summary>The SET issuer is not the one this receiver accepts.</summary>
    public const string InvalidIssuer = "invalid_issuer";

    /// <summary>The SET audience does not include this receiver.</summary>
    public const string InvalidAudience = "invalid_audience";

    /// <summary>The <c>state</c> of a verification event is not one this receiver issued for the stream.</summary>
    public const string InvalidState = "invalid_state";
}
