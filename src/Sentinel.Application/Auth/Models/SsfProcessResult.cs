namespace Sentinel.Application.Auth.Models;

public sealed record SsfProcessResult(bool IsSuccess, bool IsUnauthorized, string? Error)
{
    public bool IsRetryable { get; init; }

    /// <summary>The Security Event Token error code to report to the transmitter (RFC 8935 section 2.4).</summary>
    public string? ErrorCode { get; init; }

    public static SsfProcessResult Success() => new(true, false, null);

    public static SsfProcessResult Unauthorized(string error) => new(false, true, error);

    public static SsfProcessResult Invalid(string error) => new(false, false, error);
}
