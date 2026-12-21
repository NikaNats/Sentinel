using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Sentinel.SdJwt;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     Exact boundaries, error messages and claim projection of <see cref="SdJwtPresenter" />.
///     These close the gaps that mutation testing found in the other SD-JWT suites.
/// </summary>
public sealed class SdJwtPresenterBoundaryTests : IDisposable
{
    private const string Audience = "sentinel-api";
    private const int MaxAge = 300;

    private readonly RSA _holderKey = RSA.Create(2048);
    private readonly Dictionary<string, string> _holderJwk;
    private readonly string _holderThumbprint;
    private readonly ECDsa _issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly Mock<ISdJwtTokenValidator> _validator = new();

    // Real time for token lifetimes, injected time for key-binding age. They differ on purpose.
    private readonly DateTimeOffset _now =
        DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddDays(-30).ToUnixTimeSeconds());

    public SdJwtPresenterBoundaryTests()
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
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _holderKey.Dispose();
        _issuerKey.Dispose();
    }

    private SdJwtPresenter Create(int skewSeconds = 60, ILogger<SdJwtPresenter>? logger = null) =>
        new(_validator.Object,
            new SdJwtVerificationOptions
            {
                RequireKeyBindingNonce = false,
                AllowedClockSkewSeconds = skewSeconds,
                KeyBindingMaxAgeSeconds = MaxAge
            },
            logger ?? NullLogger<SdJwtPresenter>.Instance,
            new FixedTime(_now));

    private static string Disclosure(string json) => Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(json));

    private static string Disclosure(string name, string value) => Disclosure($"[\"salt-{name}\",\"{name}\",\"{value}\"]");

    private static string Digest(string disclosure) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(disclosure)));

    private string Issuer(string[] committed, Action<Dictionary<string, object>>? edit = null)
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "holder",
            ["_sd_alg"] = "sha-256",
            ["_sd"] = committed.Select(Digest).ToArray(),
            ["cnf"] = new Dictionary<string, string> { ["jkt"] = _holderThumbprint }
        };
        edit?.Invoke(claims);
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

    private string Binding(string issuer, string[] disclosures, long? iat = null, string? sdHash = null,
        DateTime? expires = null, object? jwk = null, bool trailingTilde = false)
    {
        var hashed = $"{issuer}~{string.Join("~", disclosures)}{(trailingTilde ? "~" : string.Empty)}";
        var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };
        var descriptor = new SecurityTokenDescriptor
        {
            TokenType = "kb+jwt",
            Audience = Audience,
            Claims = new Dictionary<string, object>
            {
                ["iat"] = iat ?? _now.ToUnixTimeSeconds(),
                ["sd_hash"] = sdHash ?? Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(hashed)))
            },
            SigningCredentials =
                new SigningCredentials(new RsaSecurityKey(_holderKey), SecurityAlgorithms.RsaSsaPssSha256),
            AdditionalHeaderClaims = new Dictionary<string, object> { ["jwk"] = jwk ?? _holderJwk }
        };
        if (expires is not null)
        {
            descriptor.Expires = expires;
            descriptor.NotBefore = expires.Value.AddMinutes(-20);
        }

        return handler.CreateToken(descriptor);
    }

    private Task<SdJwtVerificationResult> PresentAsync(string issuer, string[] disclosures, string binding,
        SdJwtPresenter? presenter = null) =>
        (presenter ?? Create()).VerifyPresentationAsync(
            $"{issuer}~{string.Join("~", disclosures)}{(disclosures.Length > 0 ? "~" : string.Empty)}{binding}",
            Audience, cancellationToken: Ct);

    [Fact]
    public async Task KeyBindingAgeUsesTheInjectedTimeProvider()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name]));

        result.IsValid.Should().BeTrue(result.Error);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(MaxAge)]
    [InlineData(100)]
    public async Task KeyBindingIsAcceptedInsideTheAgeWindow(int ageSeconds)
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name],
            Binding(issuer, [name], _now.AddSeconds(-ageSeconds).ToUnixTimeSeconds()));

        result.IsValid.Should().BeTrue(result.Error);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(MaxAge + 1)]
    public async Task KeyBindingIsRejectedJustOutsideTheAgeWindow(int ageSeconds)
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name],
            Binding(issuer, [name], _now.AddSeconds(-ageSeconds).ToUnixTimeSeconds()));

        result.Error.Should().StartWith("Key binding token is stale");
    }

    [Fact]
    public async Task ExpiredKeyBindingIsRejectedEvenWhenIatIsFresh()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name],
            Binding(issuer, [name], expires: DateTime.UtcNow.AddMinutes(-5)));

        result.Error.Should().Be("Key binding token signature or audience validation failed.");
    }

    [Fact]
    public async Task KeyBindingExpiryHonoursTheConfiguredClockSkew()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name],
            Binding(issuer, [name], expires: DateTime.UtcNow.AddSeconds(-30)), Create(skewSeconds: 60));

        result.IsValid.Should().BeTrue(result.Error);
    }

    [Fact]
    public async Task IssuerResultMarkedValidWithoutATokenIsRejected()
    {
        _validator.Setup(x => x.ValidateIssuerTokenAsync("issuer", Audience, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new SdJwtIssuerTokenValidationResult(true, null, null));

        var result = await Create().VerifyPresentationAsync("issuer~kb", Audience, cancellationToken: Ct);

        result.Error.Should().Be("Issuer token validation failed.");
    }

    [Fact]
    public async Task IssuerResultMarkedInvalidIsRejectedEvenWithAToken_AndKeepsItsError()
    {
        var issuer = Issuer([]);
        _validator.Setup(x => x.ValidateIssuerTokenAsync(issuer, Audience, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new SdJwtIssuerTokenValidationResult(false, new JsonWebToken(issuer), "issuer_revoked"));

        var result = await Create().VerifyPresentationAsync($"{issuer}~kb", Audience, cancellationToken: Ct);

        result.Error.Should().Be("issuer_revoked");
    }

    [Fact]
    public void FailureResultsAreInvalid()
    {
        SdJwtIssuerTokenValidationResult.Failure("x").IsValid.Should().BeFalse();
        SdJwtVerificationResult.Failure("x").IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task HolderJwkThatIsNotAJwkIsRejectedWithItsOwnMessage()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name], jwk: "not-a-jwk"));

        result.Error.Should().Be("Key binding token 'jwk' is not a valid JWK.");
    }

    [Theory]
    [InlineData("p")]
    [InlineData("q")]
    [InlineData("k")]
    public async Task HolderJwkWithAnyPrivateOrSymmetricMemberIsRejected(string member)
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);
        var jwk = new Dictionary<string, string>(_holderJwk) { [member] = "AQAB" };

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name], jwk: jwk));

        result.Error.Should().Be("Key binding token 'jwk' must be a public asymmetric key.");
    }

    [Fact]
    public async Task OkpHolderKeysAreNotAccepted()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);
        var jwk = new Dictionary<string, string> { ["kty"] = "OKP", ["crv"] = "Ed25519", ["x"] = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name], jwk: jwk));

        result.Error.Should().Be("Key binding token 'jwk' must be a public asymmetric key.");
    }

    [Fact]
    public async Task BlankSdHashIsReportedAsMissing()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name], sdHash: " "));

        result.Error.Should().Be("Key binding token missing 'sd_hash' claim.");
    }

    [Fact]
    public async Task SdHashOverThePresentationWithATrailingTildeIsAccepted()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name], trailingTilde: true));

        result.IsValid.Should().BeTrue(result.Error);
    }

    [Fact]
    public async Task CnfThatIsNotAnObjectIsRejected()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], claims => claims["cnf"] = "jkt");

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name]));

        result.Error.Should().Be("Issuer SD-JWT is missing required cnf.jkt holder binding.");
    }

    [Fact]
    public async Task PrincipalUsesTheSdJwtAuthenticationTypeAndHidesStructuralClaims()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name]);

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name]));

        result.IsValid.Should().BeTrue(result.Error);
        var identity = result.Principal!.Identity.Should().BeOfType<ClaimsIdentity>().Subject;
        identity.AuthenticationType.Should().Be("SD-JWT");
        identity.Claims.Select(c => c.Type).Should().NotContain(["_sd", "_sd_alg", "cnf"])
            .And.Contain(["sub", "name"]);
    }

    [Fact]
    public async Task MissingSdAlgDefaultsToSha256()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], claims => claims.Remove("_sd_alg"));

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name]));

        result.IsValid.Should().BeTrue(result.Error);
    }

    [Fact]
    public async Task UnsupportedSdAlgIsNamedInTheError()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], claims => claims["_sd_alg"] = "sha-512");

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name]));

        result.Error.Should().Be("Unsupported disclosure hash algorithm: 'sha-512'. Allowed: sha-256");
    }

    [Fact]
    public async Task NonStringDigestMakesTheDigestListMalformed()
    {
        var name = Disclosure("name", "Alice");
        var issuer = Issuer([name], claims => claims["_sd"] = new object[] { Digest(name), 42 });

        var result = await PresentAsync(issuer, [name], Binding(issuer, [name]));

        result.Error.Should().Be("Malformed disclosure digest list.");
    }

    [Fact]
    public async Task CommittedDisclosureThatIsNotATripleIsMalformed()
    {
        var pair = Disclosure("""["salt","name"]""");
        var issuer = Issuer([pair]);

        var result = await PresentAsync(issuer, [pair], Binding(issuer, [pair]));

        result.Error.Should().Be("Malformed disclosure.");
    }

    [Theory]
    [InlineData("_sd")]
    [InlineData("_sd_alg")]
    [InlineData("...")]
    [InlineData("SUB")]
    public async Task ReservedOrDuplicateDisclosureNamesAreRejected(string claimName)
    {
        var disclosure = Disclosure(claimName, "x");
        var issuer = Issuer([disclosure]);

        var result = await PresentAsync(issuer, [disclosure], Binding(issuer, [disclosure]));

        result.Error.Should().Be("Reserved or duplicate disclosure name.");
    }

    [Fact]
    public async Task WarningsGoToTheInjectedLogger()
    {
        var logger = new Mock<ILogger<SdJwtPresenter>>();
        logger.Setup(x => x.IsEnabled(It.IsAny<LogLevel>())).Returns(true);
        _validator.Setup(x => x.ValidateIssuerTokenAsync("issuer", Audience, It.IsAny<CancellationToken>()))
            .ReturnsAsync(SdJwtIssuerTokenValidationResult.Failure("bad"));

        await Create(logger: logger.Object).VerifyPresentationAsync("issuer~kb", Audience, cancellationToken: Ct);

        logger.Invocations.Should().Contain(i => i.Method.Name == nameof(ILogger.Log)
                                                 && Equals(i.Arguments[0], LogLevel.Warning));
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
