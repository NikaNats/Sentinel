namespace Sentinel.Security.Abstractions.Identity;

/// <summary>
///     Abstracts common identity provider user operations (lookup, password update, revocation).
///     Implementations should be provider-agnostic (Keycloak, Auth0, etc.).
/// </summary>
public interface IIdentityProvider
{
    /// <summary>
    ///     Creates a user in the configured identity provider and returns provider-specific user id.
    /// </summary>
    Task<string> CreateUserAsync(IdentityRegistration registration, string password,
        CancellationToken cancellationToken = default);

    /// <summary>
    ///     Retrieves user summary by email address.
    /// </summary>
    Task<IdentityUserSummary?> GetUserByEmailAsync(string email, CancellationToken cancellationToken = default);

    /// <summary>
    ///     Updates user password in the identity provider.
    /// </summary>
    Task<bool> UpdatePasswordAsync(string email, string newPassword, CancellationToken cancellationToken = default);

    /// <summary>
    ///     Updates the password of the user with this provider-specific id (the token's <c>sub</c>).
    ///     Authenticated self-service flows must use this overload: resolving the account from a mutable,
    ///     user-influenced claim such as <c>preferred_username</c> or <c>email</c> can select another user.
    ///     Providers that do not implement it keep this default and report failure.
    /// </summary>
    Task<bool> UpdatePasswordByUserIdAsync(string userId, string newPassword,
        CancellationToken cancellationToken = default) => Task.FromResult(false);

    /// <summary>
    ///     Sets or clears the email verified flag for a user.
    /// </summary>
    Task<bool> SetEmailVerifiedAsync(string userId, bool verified, CancellationToken cancellationToken = default);

    /// <summary>
    ///     Permanently deletes a user from the identity provider.
    /// </summary>
    Task<bool> DeleteUserAsync(string userId, CancellationToken cancellationToken = default);
}

/// <summary>
///     Summary of a user retrieved from the identity provider.
/// </summary>
public sealed class IdentityUserSummary
{
    public required string Id { get; init; }
    public required string Email { get; init; }
    public required string Username { get; init; }
}
