namespace Sentinel.Application.Common.Abstractions;

/// <summary>
///     The identifiers carried by a valid OpenID Connect back-channel logout token. At least one is present.
/// </summary>
/// <param name="SessionId">The <c>sid</c> claim: log out this one session.</param>
/// <param name="Subject">The <c>sub</c> claim: without <c>sid</c>, log out every session of this user.</param>
/// <param name="IssuedAt">The <c>iat</c> claim: when the identity provider ended the session, if the token states it.</param>
public sealed record LogoutTokenClaims(string? SessionId, string? Subject, DateTimeOffset? IssuedAt = null);

public interface ILogoutTokenValidator
{
    /// <summary>
    ///     Validates a back-channel logout token. Returns <see langword="null" /> when the token is invalid or
    ///     carries neither <c>sid</c> nor <c>sub</c>.
    /// </summary>
    Task<LogoutTokenClaims?> ValidateAsync(string logoutToken, CancellationToken ct);

    /// <summary>Validates the token and returns its <c>sid</c>, or <see langword="null" />.</summary>
    async Task<string?> ValidateAndExtractSessionIdAsync(string logoutToken, CancellationToken ct) =>
        (await ValidateAsync(logoutToken, ct).ConfigureAwait(false))?.SessionId;
}
