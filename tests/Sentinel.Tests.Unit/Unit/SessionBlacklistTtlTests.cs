using Sentinel.Keycloak;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     A revoked session stays in the blacklist for this long. It has to outlive every access token that was
///     issued for the session before the logout, otherwise a token could be accepted again once the entry expires.
///     Keycloak caps an access token at its SSO session, so the default follows the session length.
/// </summary>
public sealed class SessionBlacklistTtlTests
{
    [Fact]
    public void DefaultCoversTheLongestUsualAccessTokenByAWideMargin()
    {
        var ttl = new KeycloakOptions().ResolveSessionBlacklistTtl();

        Assert.Equal(TimeSpan.FromHours(8), ttl);
        // Keycloak's default access token lifespan is 5 minutes; even a lifespan of one hour is covered.
        Assert.True(ttl >= TimeSpan.FromHours(1));
    }

    [Fact]
    public void ConfiguredSessionLengthIsUsed()
    {
        var ttl = new KeycloakOptions { SsoSessionMaxLifespanSeconds = 36_000 }.ResolveSessionBlacklistTtl();

        Assert.Equal(TimeSpan.FromHours(10), ttl);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void NonPositiveSessionLengthFallsBackToTheDefaultInsteadOfExpiringAtOnce(int seconds)
    {
        var ttl = new KeycloakOptions { SsoSessionMaxLifespanSeconds = seconds }.ResolveSessionBlacklistTtl();

        Assert.Equal(TimeSpan.FromHours(8), ttl);
    }
}
