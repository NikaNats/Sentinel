namespace Sentinel.Infrastructure.Auth;

/// <summary>
///     Settings for back-channel logout tokens only. They never widen what the API accepts as an access token.
/// </summary>
public sealed class LogoutTokenOptions
{
    /// <summary>
    ///     The <c>aud</c> that logout tokens must carry, for hosts where it differs from <c>Sentinel:Audience</c>.
    ///     Keycloak sets it to the Client ID of the client that holds the user's session. When empty, logout
    ///     tokens are validated against the API audience, like access tokens.
    /// </summary>
    public string? Audience { get; set; }
}
