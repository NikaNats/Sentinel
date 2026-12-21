using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Sentinel.SdJwt;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     Holder binding with RSA keys and the rule that only disclosures committed by the issuer become claims.
/// </summary>
public sealed class SdJwtPresenterBindingTests : IDisposable
{
    private const string Audience = "sentinel-api";
    private readonly ECDsa _issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly RSA _holderKey = RSA.Create(2048);
    private readonly Dictionary<string, string> _holderJwk;
    private readonly string _holderThumbprint;
    private readonly SdJwtPresenter _sut;
    private readonly Mock<ISdJwtTokenValidator> _validator = new();

    public SdJwtPresenterBindingTests()
    {
        var p = _holderKey.ExportParameters(false);
        _holderJwk = new Dictionary<string, string>
        {
            ["kty"] = "RSA",
            ["n"] = Base64UrlEncoder.Encode(p.Modulus),
            ["e"] = Base64UrlEncoder.Encode(p.Exponent)
        };
        var canonical = $"{{\"e\":\"{_holderJwk["e"]}\",\"kty\":\"RSA\",\"n\":\"{_holderJwk["n"]}\"}}";
        _holderThumbprint = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

        _sut = new SdJwtPresenter(_validator.Object, new SdJwtVerificationOptions
        {
            RequireKeyBindingNonce = false,
            AllowedClockSkewSeconds = 60,
            KeyBindingMaxAgeSeconds = 300
        }, NullLogger<SdJwtPresenter>.Instance);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _issuerKey.Dispose();
        _holderKey.Dispose();
    }

    private static string Disclosure(string name, string value) =>
        Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes($"[\"salt-{name}\",\"{name}\",\"{value}\"]"));

    private static string Digest(string disclosure) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(disclosure)));

    private string Issuer(string[]? committed, string? jkt)
    {
        var claims = new Dictionary<string, object> { ["sub"] = "holder", ["_sd_alg"] = "sha-256" };
        if (committed is not null)
        {
            claims["_sd"] = committed.Select(Digest).ToArray();
        }

        if (jkt is not null)
        {
            claims["cnf"] = new Dictionary<string, string> { ["jkt"] = jkt };
        }

        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://issuer.example",
            Audience = Audience,
            Claims = claims,
            Expires = DateTime.UtcNow.AddMinutes(10),
            SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(_issuerKey), SecurityAlgorithms.EcdsaSha256)
        });
        _validator.Setup(x => x.ValidateIssuerTokenAsync(token, Audience, It.IsAny<CancellationToken>()))
            .ReturnsAsync(SdJwtIssuerTokenValidationResult.Success(new JsonWebToken(token)));
        return token;
    }

    private string Binding(string issuer, string[] disclosures, object? jwkHeader = null)
    {
        var sdHash = Base64UrlEncoder.Encode(
            SHA256.HashData(Encoding.ASCII.GetBytes($"{issuer}~{string.Join("~", disclosures)}")));
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            TokenType = "kb+jwt",
            Audience = Audience,
            Claims = new Dictionary<string, object>
            {
                ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                ["sd_hash"] = sdHash
            },
            Expires = DateTime.UtcNow.AddMinutes(10),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(_holderKey), SecurityAlgorithms.RsaSsaPssSha256),
            AdditionalHeaderClaims = new Dictionary<string, object> { ["jwk"] = jwkHeader ?? _holderJwk }
        });
    }

    private Task<SdJwtVerificationResult> PresentAsync(string issuer, string[] disclosures, string? binding = null) =>
        _sut.VerifyPresentationAsync(
            $"{issuer}~{string.Join("~", disclosures)}{(disclosures.Length > 0 ? "~" : string.Empty)}{binding ?? Binding(issuer, disclosures)}",
            Audience, cancellationToken: Ct);

    [Fact]
    public async Task RsaHolderKeyBoundByTheIssuerIsAccepted()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], _holderThumbprint);

        var result = await PresentAsync(issuer, [name]);

        result.IsValid.Should().BeTrue(result.Error);
        result.Principal!.FindFirst("name")!.Value.Should().Be("Alice");
    }

    [Fact]
    public async Task RsaHolderKeyThatTheIssuerDidNotBindIsRejected()
    {
        var name = Disclosure("name", "Alice");
        using var other = RSA.Create(2048);
        var p = other.ExportParameters(false);
        var canonical =
            $"{{\"e\":\"{Base64UrlEncoder.Encode(p.Exponent)}\",\"kty\":\"RSA\",\"n\":\"{Base64UrlEncoder.Encode(p.Modulus)}\"}}";
        var issuer = Issuer([name], Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))));

        var result = await PresentAsync(issuer, [name]);

        result.IsValid.Should().BeFalse();
        result.Error.Should().Contain("cnf.jkt");
    }

    [Fact]
    public async Task DisclosureTheIssuerNeverCommittedToDoesNotBecomeAClaim()
    {
        var name = Disclosure("name", "Alice");
        var forged = Disclosure("role", "admin");
        var issuer = Issuer([name], _holderThumbprint);

        var result = await PresentAsync(issuer, [name, forged]);

        result.IsValid.Should().BeTrue(result.Error);
        result.Principal!.FindFirst("name")!.Value.Should().Be("Alice");
        result.Principal.FindFirst("role").Should().BeNull("the holder cannot add claims the issuer did not sign");
    }

    [Fact]
    public async Task IssuerTokenWithoutSelectiveClaimsYieldsNoDisclosedClaims()
    {
        var forged = Disclosure("role", "admin");
        var issuer = Issuer(null, _holderThumbprint);

        var result = await PresentAsync(issuer, [forged]);

        result.IsValid.Should().BeTrue(result.Error);
        result.Principal!.FindFirst("role").Should().BeNull();
    }

    [Fact]
    public async Task EmptyDisclosureSegmentIsRejected()
    {
        var issuer = Issuer([Disclosure("name", "Alice")], _holderThumbprint);

        var result = await PresentAsync(issuer, [""]);

        result.IsValid.Should().BeFalse();
        result.Error.Should().Be("Empty disclosure.");
    }

    [Fact]
    public async Task KeyBindingThatIsNotAJwtIsRejected()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], _holderThumbprint);

        var result = await PresentAsync(issuer, [name], "not-a-jwt");

        result.IsValid.Should().BeFalse();
        result.Error.Should().Be("Invalid key binding token format.");
    }

    [Theory]
    [InlineData("just a string")]
    [InlineData("")]
    public async Task KeyBindingWithAnUnusableJwkHeaderIsRejected(string jwk)
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], _holderThumbprint);

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name], jwk));

        result.IsValid.Should().BeFalse();
        result.Principal.Should().BeNull();
    }

    [Fact]
    public async Task KeyBindingWhoseJwkHasNoKeyTypeIsRejected()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], _holderThumbprint);
        var jwk = new Dictionary<string, string> { ["n"] = _holderJwk["n"], ["e"] = _holderJwk["e"] };

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name], jwk));

        result.IsValid.Should().BeFalse();
        result.Principal.Should().BeNull();
    }

    private string CustomBinding(string issuer, string[] disclosures, string? typ, bool withExp,
        SigningCredentials? credentials = null, object? jwkHeader = null)
    {
        var sdHash = Base64UrlEncoder.Encode(
            SHA256.HashData(Encoding.ASCII.GetBytes($"{issuer}~{string.Join("~", disclosures)}")));
        var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = withExp };
        var descriptor = new SecurityTokenDescriptor
        {
            TokenType = typ,
            Audience = Audience,
            Claims = new Dictionary<string, object>
            {
                ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                ["sd_hash"] = sdHash
            },
            SigningCredentials = credentials
                                 ?? new SigningCredentials(new RsaSecurityKey(_holderKey), SecurityAlgorithms.RsaSsaPssSha256),
            AdditionalHeaderClaims = new Dictionary<string, object> { ["jwk"] = jwkHeader ?? _holderJwk }
        };
        if (withExp)
        {
            descriptor.Expires = DateTime.UtcNow.AddMinutes(10);
        }

        return handler.CreateToken(descriptor);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("JWT")]
    [InlineData("dpop+jwt")]
    public async Task KeyBindingWithoutTheKbJwtTypeIsRejected(string? typ)
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], _holderThumbprint);

        var result = await PresentAsync(issuer, [name], CustomBinding(issuer, [name], typ, withExp: true));

        result.IsValid.Should().BeFalse();
        result.Error.Should().Contain("kb+jwt");
    }

    [Fact]
    public async Task KeyBindingWithoutExpIsAcceptedBecauseFreshnessComesFromIat()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], _holderThumbprint);

        var result = await PresentAsync(issuer, [name], CustomBinding(issuer, [name], "kb+jwt", withExp: false));

        result.IsValid.Should().BeTrue(result.Error);
    }

    [Fact]
    public async Task SymmetricHolderKeyIsRejectedEvenIfTheIssuerBoundItsThumbprint()
    {
        var name = Disclosure("name", "Alice");
        var secret = RandomNumberGenerator.GetBytes(32);
        var k = Base64UrlEncoder.Encode(secret);
        var octThumbprint = Base64UrlEncoder.Encode(
            SHA256.HashData(Encoding.UTF8.GetBytes($"{{\"k\":\"{k}\",\"kty\":\"oct\"}}")));
        var issuer = Issuer([name], octThumbprint);
        var binding = CustomBinding(issuer, [name], "kb+jwt", withExp: true,
            new SigningCredentials(new SymmetricSecurityKey(secret), SecurityAlgorithms.HmacSha256),
            new Dictionary<string, string> { ["kty"] = "oct", ["k"] = k });

        var result = await PresentAsync(issuer, [name], binding);

        result.IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task HolderJwkCarryingPrivateKeyMaterialIsRejected()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], _holderThumbprint);
        var p = _holderKey.ExportParameters(true);
        var withPrivate = new Dictionary<string, string>(_holderJwk) { ["d"] = Base64UrlEncoder.Encode(p.D) };

        var result = await PresentAsync(issuer, [name],
            CustomBinding(issuer, [name], "kb+jwt", withExp: true, jwkHeader: withPrivate));

        result.IsValid.Should().BeFalse();
        result.Error.Should().Contain("public asymmetric key");
    }
}
