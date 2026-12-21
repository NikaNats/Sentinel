using Sentinel.Application.Auth.Interfaces;

namespace Sentinel.Application.Auth;

public static class AuthRevocationServiceExtensions
{
    /// <summary>
    ///     Revokes every session of a subject at the identity provider and also blacklists each session id locally.
    ///     The identity provider only ends the sessions; access tokens that were already issued stay valid until
    ///     they expire unless their <c>sid</c> is blacklisted. The sessions are listed first because they are no
    ///     longer listed once the logout has run. Sessions created afterwards get new ids, so a later login is not
    ///     affected. If the blacklist is unavailable the exception propagates before any logout happens.
    /// </summary>
    public static async Task<bool> RevokeAllSessionsAndBlacklistAsync(
        this IAuthRevocationService service,
        string subjectId,
        Func<string, CancellationToken, Task> blacklistSession,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentNullException.ThrowIfNull(blacklistSession);

        var sessions = await service.GetActiveSessionsAsync(subjectId, ct).ConfigureAwait(false);
        if (sessions is not null)
        {
            foreach (var session in sessions)
            {
                if (!string.IsNullOrWhiteSpace(session.SessionId))
                {
                    await blacklistSession(session.SessionId, ct).ConfigureAwait(false);
                }
            }
        }

        return await service.RevokeAllSessionsAsync(subjectId, ct).ConfigureAwait(false);
    }
}
