using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Sentinel.Application.Common.Abstractions;
using Sentinel.Infrastructure.Auth;

namespace Sentinel.Tests.Unit.Auth;

/// <summary>
///     RFC 6587 OIDC Backchannel Logout Token Validation Tests
///     OIDC Backchannel Logout (OIDC Back-Channel Logout 1.0) mandates strict requirements:
///     - Logout tokens MUST NOT contain a 'nonce' claim (distinguishes from ID tokens)
///     - Logout tokens MUST contain an 'events' claim with backchannel-logout event
///     - Missing these triggers a security rejection (prevents token replay attacks)
///     These tests verify compliance and prevent CVE-class vulnerabilities where
///     a standard ID token could be repurposed as a logout token.
/// </summary>
public sealed class LogoutTokenValidatorTests
{
    private readonly Mock<IOptionsMonitor<JwtBearerOptions>> _optionsMonitorMock;
    private readonly ECDsaSecurityKey _securityKey;
    private readonly ECDsa _signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ILogoutTokenValidator _sut;

    public LogoutTokenValidatorTests()
    {
        _securityKey = new ECDsaSecurityKey(_signingKey) { KeyId = "test-key" };
        var options = new JwtBearerOptions
        {
            TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = _securityKey,
                ValidateAudience = false,
                ValidateIssuer = false,
                ValidateLifetime = false
            }
        };

        _optionsMonitorMock = new Mock<IOptionsMonitor<JwtBearerOptions>>();
        _optionsMonitorMock
            .Setup(m => m.Get(JwtBearerDefaults.AuthenticationScheme))
            .Returns(options);

        _sut = new LogoutTokenValidator(_optionsMonitorMock.Object, NullLogger<LogoutTokenValidator>.Instance);
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenForbiddenNoncePresent_ReturnsNull()
    {
        // OIDC Back-Channel Logout 1.0 Section 2: Logout tokens MUST NOT contain a nonce claim
        // This test ensures attacker cannot replay an ID token as a logout token
        var token = CreateToken(new Dictionary<string, object>
        {
            ["sid"] = "session-123",
            ["nonce"] = "forbidden-nonce", // MUST be rejected
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = true
            }
        });

        var result = await _sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None);

        result.Should().BeNull("Logout tokens MUST NOT contain nonce per OIDC Back-Channel Logout 1.0");
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenEventsClaimMissing_ReturnsNull()
    {
        // OIDC Back-Channel Logout 1.0 Section 2: MUST contain the backchannel-logout event
        // Missing events claim means this is not a valid logout token
        var token = CreateToken(new Dictionary<string, object>
        {
            ["sid"] = "session-123"
            // Missing 'events' claim entirely
        });

        var result = await _sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None);

        result.Should().BeNull("Logout tokens MUST contain events claim per OIDC Back-Channel Logout 1.0");
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenBackchannelLogoutEventMissing_ReturnsNull()
    {
        // OIDC Back-Channel Logout 1.0 Section 2: Must have SPECIFIC backchannel-logout event
        // Having an 'events' claim but wrong event type is invalid
        var token = CreateToken(new Dictionary<string, object>
        {
            ["sid"] = "session-123",
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/wrong-event-type"] = true
            }
        });

        var result = await _sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None);

        result.Should().BeNull("Logout tokens MUST contain backchannel-logout event");
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenValidCompliant_ReturnsSid()
    {
        // OIDC Back-Channel Logout 1.0 compliant logout token: has sid, has events claim, no nonce
        var expectedSid = "session-secure-uuid-1234";
        var token = CreateToken(new Dictionary<string, object>
        {
            ["sid"] = expectedSid,
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = true
            }
        });

        var result = await _sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None);

        result.Should().Be(expectedSid);
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenSidMissing_ReturnsNull()
    {
        // OIDC Back-Channel Logout 1.0: sid (session identifier) is essential to identify which session to logout
        var token = CreateToken(new Dictionary<string, object>
        {
            // Missing 'sid'
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = true
            }
        });

        var result = await _sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None);

        result.Should().BeNull("Logout tokens MUST contain sid claim");
    }

    [Fact]
    public async Task ValidateAsync_WhenOnlySubIsPresent_ReturnsTheSubjectForAUserWideLogout()
    {
        var token = CreateToken(new Dictionary<string, object>
        {
            ["sub"] = "user-42",
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = true
            }
        });

        var claims = await _sut.ValidateAsync(token, CancellationToken.None);

        claims.Should().BeEquivalentTo(new LogoutTokenClaims(null, "user-42"), o => o.Excluding(c => c.IssuedAt));
    }

    [Fact]
    public async Task ValidateAsync_WhenSidAndSubArePresent_ReturnsBoth()
    {
        var token = CreateToken(new Dictionary<string, object>
        {
            ["sid"] = "sid-1",
            ["sub"] = "user-42",
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = true
            }
        });

        (await _sut.ValidateAsync(token, CancellationToken.None)).Should().BeEquivalentTo(new LogoutTokenClaims("sid-1", "user-42"), o => o.Excluding(c => c.IssuedAt));
    }

    [Fact]
    public async Task ValidateAsync_WhenNeitherSidNorSubIsPresent_ReturnsNull()
    {
        var token = CreateToken(new Dictionary<string, object>
        {
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = true
            }
        });

        (await _sut.ValidateAsync(token, CancellationToken.None)).Should().BeNull();
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenKeysComeFromIssuerMetadata_ReturnsSid()
    {
        // Real hosts configure an Authority: signing keys live in the JwtBearer configuration manager,
        // not in TokenValidationParameters. The validator must resolve them the way JwtBearer does.
        var metadata = new OpenIdConnectConfiguration { Issuer = "https://issuer" };
        metadata.SigningKeys.Add(_securityKey);
        var options = new JwtBearerOptions
        {
            ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(metadata),
            TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                ValidIssuer = "https://issuer",
                ValidAudience = "api"
            }
        };
        var monitor = new Mock<IOptionsMonitor<JwtBearerOptions>>();
        monitor.Setup(m => m.Get(JwtBearerDefaults.AuthenticationScheme)).Returns(options);
        ILogoutTokenValidator sut = new LogoutTokenValidator(monitor.Object, NullLogger<LogoutTokenValidator>.Instance);

        var token = CreateToken(new Dictionary<string, object>
        {
            ["sid"] = "session-from-metadata",
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = true
            }
        });

        (await sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None)).Should().Be("session-from-metadata");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ValidateAndExtractSessionIdAsync_WhenTokenIsBlank_ReturnsNull(string token)
    {
        (await _sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None)).Should().BeNull();
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenSignedByAnotherKey_ReturnsNull()
    {
        using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var forged = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object>
            {
                ["iss"] = "https://issuer",
                ["sid"] = "victim-session",
                ["events"] = new Dictionary<string, object>
                {
                    ["http://schemas.openid.net/event/backchannel-logout"] = true
                }
            },
            Expires = DateTime.UtcNow.AddHours(1),
            SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(attackerKey) { KeyId = "test-key" },
                SecurityAlgorithms.EcdsaSha256)
        });

        (await _sut.ValidateAndExtractSessionIdAsync(forged, CancellationToken.None)).Should()
            .BeNull("a logout token signed by an unknown key must never revoke a session");
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenTokenIsExpired_ReturnsNull()
    {
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object>
            {
                ["sid"] = "session-123",
                ["events"] = new Dictionary<string, object>
                {
                    ["http://schemas.openid.net/event/backchannel-logout"] = true
                }
            },
            NotBefore = DateTime.UtcNow.AddHours(-2),
            IssuedAt = DateTime.UtcNow.AddHours(-2),
            Expires = DateTime.UtcNow.AddHours(-1),
            SigningCredentials = new SigningCredentials(_securityKey, SecurityAlgorithms.EcdsaSha256)
        });

        (await _sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None)).Should()
            .BeNull("lifetime validation is forced on even when the host disabled it for access tokens");
    }

    [Fact]
    public async Task ValidateAndExtractSessionIdAsync_WhenMetadataComesFromACustomConfigurationManager_ReturnsSid()
    {
        var metadata = new OpenIdConnectConfiguration { Issuer = "https://issuer" };
        metadata.SigningKeys.Add(_securityKey);
        var manager = new Mock<IConfigurationManager<OpenIdConnectConfiguration>>();
        manager.Setup(m => m.GetConfigurationAsync(It.IsAny<CancellationToken>())).ReturnsAsync(metadata);
        var options = new JwtBearerOptions
        {
            ConfigurationManager = manager.Object,
            TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                ValidIssuer = "https://issuer",
                ValidAudience = "api"
            }
        };
        var monitor = new Mock<IOptionsMonitor<JwtBearerOptions>>();
        monitor.Setup(m => m.Get(JwtBearerDefaults.AuthenticationScheme)).Returns(options);
        ILogoutTokenValidator sut = new LogoutTokenValidator(monitor.Object, NullLogger<LogoutTokenValidator>.Instance);

        var token = CreateToken(new Dictionary<string, object>
        {
            ["sid"] = "session-from-custom-manager",
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = true
            }
        });

        (await sut.ValidateAndExtractSessionIdAsync(token, CancellationToken.None)).Should()
            .Be("session-from-custom-manager");
    }

    private string CreateToken(Dictionary<string, object> customClaims)
    {
        var claims = new Dictionary<string, object>
        {
            ["iss"] = "https://issuer",
            ["aud"] = "api",
            ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["exp"] = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds()
        };

        foreach (var c in customClaims)
        {
            claims[c.Key] = c.Value;
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Claims = claims,
            SigningCredentials = new SigningCredentials(_securityKey, SecurityAlgorithms.EcdsaSha256)
        };

        return new JsonWebTokenHandler().CreateToken(descriptor);
    }
}
