namespace Sentinel.Security.Abstractions.Session;

/// <summary>
///     Records, per subject, a point in time before which every issued token is revoked.
///     Used when a whole user (not one session) is logged out, for example an OpenID Connect back-channel
///     logout token that carries <c>sub</c> but no <c>sid</c>. Unlike a subject blacklist this does not lock
///     the user out: tokens issued after the revocation keep working.
/// </summary>
public interface ISubjectRevocationStore
{
    /// <summary>
    ///     Revokes every token of <paramref name="subject" /> issued at or before <paramref name="revokedBefore" />.
    ///     A later value never moves backwards: the stored point in time is the maximum of all revocations.
    /// </summary>
    /// <param name="subject">The subject (<c>sub</c>) whose tokens are revoked.</param>
    /// <param name="revokedBefore">Tokens issued at or before this instant are revoked.</param>
    /// <param name="retainUntil">
    ///     How long the record must be kept: at least until every token issued before
    ///     <paramref name="revokedBefore" /> has expired.
    /// </param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="Exceptions.SessionBlacklistUnavailableException">Thrown if the store is unreachable.</exception>
    Task RevokeTokensIssuedBeforeAsync(string subject, DateTimeOffset revokedBefore, DateTimeOffset retainUntil,
        CancellationToken cancellationToken = default);

    /// <summary>
    ///     Returns the instant at or before which tokens of <paramref name="subject" /> are revoked, or
    ///     <see langword="null" /> when no revocation is recorded.
    /// </summary>
    /// <exception cref="Exceptions.SessionBlacklistUnavailableException">Thrown if the store is unreachable.</exception>
    Task<DateTimeOffset?> GetTokensRevokedBeforeAsync(string subject, CancellationToken cancellationToken = default);

    /// <summary>
    ///     Removes records whose retention has passed (no-op for stores with native expiry).
    /// </summary>
    Task CleanupExpiredAsync(CancellationToken cancellationToken = default);
}
