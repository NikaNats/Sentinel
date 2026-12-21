using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Sentinel.SSF;

/// <summary>
///     Creates and checks the <c>state</c> of a stream verification (SSF 1.0 section 8.1.4). The value is
///     authenticated with a key that all replicas share, so any replica can check the answer without shared storage.
/// </summary>
public sealed class SsfVerificationState
{
    private const int NonceBytes = 16;
    private readonly byte[] _key;

    /// <summary>Derives the key from a secret, normally <c>Ssf:AuthToken</c>.</summary>
    public SsfVerificationState(string secret)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secret);
        _key = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), "sentinel ssf verification state v1"u8);
    }

    /// <summary>Creates a state value for one verification request of the stream.</summary>
    public string Create(string streamId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(streamId);
        var state = new byte[NonceBytes + HMACSHA256.HashSizeInBytes];
        RandomNumberGenerator.Fill(state.AsSpan(0, NonceBytes));
        Sign(state.AsSpan(0, NonceBytes), streamId, state.AsSpan(NonceBytes));
        return Base64Url.EncodeToString(state);
    }

    /// <summary>Whether this receiver created the state for this stream.</summary>
    public bool IsValid(string? state, string? streamId)
    {
        const int size = NonceBytes + HMACSHA256.HashSizeInBytes;
        Span<byte> decoded = stackalloc byte[size];
        if (string.IsNullOrEmpty(streamId) || state is null || state.Length != Base64Url.GetEncodedLength(size)
            || Base64Url.DecodeFromChars(state, decoded, out _, out var written) != OperationStatus.Done
            || written != size)
        {
            return false;
        }

        Span<byte> expected = stackalloc byte[HMACSHA256.HashSizeInBytes];
        Sign(decoded[..NonceBytes], streamId, expected);
        return CryptographicOperations.FixedTimeEquals(expected, decoded[NonceBytes..]);
    }

    private void Sign(ReadOnlySpan<byte> nonce, string streamId, Span<byte> destination)
    {
        var id = Encoding.UTF8.GetBytes(streamId);
        var data = new byte[nonce.Length + id.Length];
        nonce.CopyTo(data);
        id.CopyTo(data, nonce.Length);
        HMACSHA256.HashData(_key, data, destination);
    }
}

/// <summary>
///     Confirms the <c>state</c> and stream of a verification event. A transmitter may also send a verification event
///     without being asked; that one carries no state and is acknowledged.
/// </summary>
public sealed class SsfVerificationEventHandler(
    SsfVerificationState verificationState,
    ILogger<SsfVerificationEventHandler> logger) : ISsfEventHandler
{
    /// <summary>The verification event type of SSF 1.0.</summary>
    public const string VerificationEventType =
        "https://schemas.openid.net/secevent/ssf/event-type/verification";

    /// <inheritdoc />
    public string EventType => VerificationEventType;

    /// <inheritdoc />
    public Task<SecurityResult> HandleAsync(JsonElement payload, SsfEventToken token,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (payload.ValueKind != JsonValueKind.Object || !payload.TryGetProperty("state", out var state))
        {
            return Task.FromResult(SecurityResult.CreateSuccess());
        }

        var streamId = token.SubjectId is { } subjectId ? SsfSubjects.OpaqueId(subjectId) : null;
        if (state.ValueKind == JsonValueKind.String && verificationState.IsValid(state.GetString(), streamId))
        {
            return Task.FromResult(SecurityResult.CreateSuccess());
        }

        logger.LogWarning("Rejected a verification event: this receiver did not issue its state for that stream.");
        return Task.FromResult(SecurityResult.Failure("The state was not issued for this stream.") with
        {
            ErrorCode = SsfErrorCodes.InvalidState
        });
    }
}
