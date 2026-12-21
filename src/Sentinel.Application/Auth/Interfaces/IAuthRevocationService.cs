using Sentinel.Application.Auth.Models;

namespace Sentinel.Application.Auth.Interfaces;

public interface IAuthRevocationService
{
    Task<IReadOnlyCollection<UserSessionInfo>> GetActiveSessionsAsync(string subjectId, CancellationToken ct);

    /// <summary>
    ///     Lists the subject's active sessions, or returns <see langword="null" /> when the identity provider could
    ///     not be asked. Unlike <see cref="GetActiveSessionsAsync" />, an empty list here means "no sessions",
    ///     never "unknown". Implementations that cannot tell the two apart keep the default.
    /// </summary>
    async Task<IReadOnlyCollection<UserSessionInfo>?> TryGetActiveSessionsAsync(string subjectId,
        CancellationToken ct) => await GetActiveSessionsAsync(subjectId, ct).ConfigureAwait(false);
    Task<bool> RevokeSessionAsync(string subjectId, string sessionId, CancellationToken ct);
    Task<bool> RevokeCurrentSessionAsync(string refreshToken, CancellationToken ct);
    Task<bool> RevokeAllSessionsAsync(string subjectId, CancellationToken ct);
    Task<bool> DeleteAccountAsync(string subjectId, CancellationToken ct);
}
