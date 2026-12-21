using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Sentinel.AspNetCore.Ssf;
using Sentinel.Security.Abstractions.SSF;

namespace Sentinel.Tests.Unit.Unit;

public sealed class JwksSsfTokenValidatorTests : IDisposable
{
    private const string Issuer = "https://idp.example.test/realms/sentinel";
    private const string Audience = "sentinel-api";
    private const string SessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

    private readonly ECDsa _issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose()
    {
        _issuerKey.Dispose();
        _attackerKey.Dispose();
    }

    [Fact(DisplayName = "✅ SET: valid signature, issuer and audience yields events")]
    public async Task ValidSet_Succeeds()
    {
        var result = await CreateValidator().ValidateAsync(Sign(_issuerKey, Issuer), TestContext.Current.CancellationToken);

        result.IsValid.Should().BeTrue();
        result.Token!.Events.Should().ContainKey(SessionRevoked);
        result.Token.Subject.Should().Be("user-1");
    }

    [Fact(DisplayName = "🔴 SET: signature from a key outside the JWKS is rejected without leaking details")]
    public async Task ForeignKey_IsRejectedGenerically()
    {
        var result = await CreateValidator().ValidateAsync(Sign(_attackerKey, Issuer), TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        result.Error.Should().Be("SET signature or claims validation failed.");
    }

    [Fact(DisplayName = "🔴 SET: wrong issuer is rejected")]
    public async Task WrongIssuer_IsRejected()
    {
        var result = await CreateValidator().ValidateAsync(Sign(_issuerKey, "https://evil.example.test"),
            TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        result.Error.Should().NotContain("IDX");
    }

    [Fact(DisplayName = "🔴 SET: token without an events object is rejected")]
    public async Task MissingEvents_IsRejected()
    {
        var result = await CreateValidator().ValidateAsync(Sign(_issuerKey, Issuer, includeEvents: false),
            TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
    }

    [Theory(DisplayName = "🔴 SET: a token that is not typed secevent+jwt is rejected")]
    [InlineData(null)]
    [InlineData("JWT")]
    [InlineData("logout+jwt")]
    public async Task UntypedOrWronglyTypedTokenIsRejected(string? typ)
    {
        var result = await CreateValidator().ValidateAsync(Sign(_issuerKey, Issuer, typ: typ),
            TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
    }

    [Fact(DisplayName = "✅ SET: the media-type form application/secevent+jwt is accepted")]
    public async Task MediaTypeFormIsAccepted()
    {
        var result = await CreateValidator().ValidateAsync(Sign(_issuerKey, Issuer, typ: "application/secevent+jwt"),
            TestContext.Current.CancellationToken);

        result.IsValid.Should().BeTrue();
    }

    [Fact(DisplayName = "🔴 SET: each rejection has its RFC 8935 error code")]
    public async Task RejectionsHaveACode()
    {
        var validator = CreateValidator();
        var ct = TestContext.Current.CancellationToken;

        (await validator.ValidateAsync(Sign(_attackerKey, Issuer), ct)).ErrorCode.Should().Be("invalid_key");
        (await validator.ValidateAsync(Sign(_issuerKey, "https://evil.example.test"), ct)).ErrorCode.Should().Be("invalid_issuer");
        (await validator.ValidateAsync(Sign(_issuerKey, Issuer, audience: "other"), ct)).ErrorCode.Should().Be("invalid_audience");
        (await validator.ValidateAsync(Sign(_issuerKey, Issuer, typ: "JWT"), ct)).ErrorCode.Should().Be("invalid_request");
    }

    [Fact(DisplayName = "✅ SET: the standard sub_id is read, and a set without sub has a null subject")]
    public async Task ReadsSubId()
    {
        var subjectId = new Dictionary<string, object> { ["format"] = "opaque", ["id"] = "s-1" };
        var result = await CreateValidator().ValidateAsync(
            Sign(_issuerKey, Issuer, subject: null, subjectId: subjectId), TestContext.Current.CancellationToken);

        result.IsValid.Should().BeTrue();
        result.Token!.Subject.Should().BeNull();
        result.Token.SubjectId!.Value.GetProperty("id").GetString().Should().Be("s-1");
    }

    [Fact(DisplayName = "🔴 SET: a sub_id that is not an object is rejected")]
    public async Task RejectsAMalformedSubId()
    {
        var result = await CreateValidator().ValidateAsync(Sign(_issuerKey, Issuer, subjectId: "s-1"),
            TestContext.Current.CancellationToken);

        result.Error.Should().Be("SET sub_id is not an object.");
    }

    [Theory(DisplayName = "🔴 SET: RS256 needs the opt-in and a key of at least 2048 bits")]
    [InlineData(false, 2048, false)]
    [InlineData(true, 1024, false)]
    [InlineData(true, 2048, true)]
    public async Task Rs256IsOptIn(bool allowed, int keySize, bool valid)
    {
        using var rsa = RSA.Create(keySize);
        var key = new RsaSecurityKey(rsa) { KeyId = "issuer-key" };
        var config = new OpenIdConnectConfiguration { Issuer = Issuer };
        config.SigningKeys.Add(new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = "issuer-key" });
        var validator = new JwksSsfTokenValidator(Issuer, Audience, new FixedConfigurationManager(config),
            NullLogger<JwksSsfTokenValidator>.Instance, allowed);
        var set = keySize >= 2048
            ? Sign(new SigningCredentials(key, SecurityAlgorithms.RsaSha256), Issuer)
            : SignWithSmallKey(rsa);

        var result = await validator.ValidateAsync(set, TestContext.Current.CancellationToken);

        result.IsValid.Should().Be(valid);
    }

    [Fact(DisplayName = "🔴 SET: metadata of a different issuer is not used")]
    public async Task RejectsMetadataOfAnotherIssuer()
    {
        var config = new OpenIdConnectConfiguration { Issuer = "https://evil.example.test" };
        config.SigningKeys.Add(new ECDsaSecurityKey(_issuerKey) { KeyId = "issuer-key" });
        var validator = new JwksSsfTokenValidator(Issuer, Audience, new FixedConfigurationManager(config),
            NullLogger<JwksSsfTokenValidator>.Instance);

        var result = await validator.ValidateAsync(Sign(_issuerKey, Issuer), TestContext.Current.CancellationToken);

        result.ErrorCode.Should().Be("invalid_issuer");
    }

    [Theory(DisplayName = "✅ SET: registration reads the document the transmitter publishes")]
    [InlineData(false, "https://idp.example.test/realms/sentinel/.well-known/openid-configuration")]
    [InlineData(true, "https://idp.example.test/.well-known/ssf-configuration/realms/sentinel")]
    public async Task RegistrationUsesTheRightMetadata(bool transmitterMetadata, string expected)
    {
        using var backchannel = new MetadataHandler(_issuerKey);
        await using var provider = new ServiceCollection().AddLogging().AddSentinelSsfTokenValidation(
            new SsfTokenValidationOptions
            {
                Issuer = Issuer,
                Audience = Audience,
                UseTransmitterMetadata = transmitterMetadata,
                Backchannel = backchannel
            }).BuildServiceProvider();

        var result = await provider.GetRequiredService<ISsfTokenValidator>()
            .ValidateAsync(Sign(_issuerKey, Issuer), TestContext.Current.CancellationToken);

        result.IsValid.Should().BeTrue();
        backchannel.Requests.Should().Equal(expected, "https://idp.example.test/jwks");
    }

    private static string SignWithSmallKey(RSA rsa)
    {
        var header = Base64UrlEncoder.Encode("""{"alg":"RS256","typ":"secevent+jwt","kid":"issuer-key"}""");
        var payload = Base64UrlEncoder.Encode(
            $$$"""{"iss":"{{{Issuer}}}","aud":"{{{Audience}}}","jti":"j","iat":{{{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}}},"events":{"{{{SessionRevoked}}}":{} } }""");
        var signature = rsa.SignData(System.Text.Encoding.ASCII.GetBytes($"{header}.{payload}"),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{header}.{payload}.{Base64UrlEncoder.Encode(signature)}";
    }

    private JwksSsfTokenValidator CreateValidator()
    {
        var config = new OpenIdConnectConfiguration();
        config.SigningKeys.Add(new ECDsaSecurityKey(_issuerKey) { KeyId = "issuer-key" });
        return new JwksSsfTokenValidator(Issuer, Audience,
            new FixedConfigurationManager(config),
            NullLogger<JwksSsfTokenValidator>.Instance);
    }

    private static string Sign(ECDsa key, string issuer, bool includeEvents = true, string? typ = "secevent+jwt",
        string audience = Audience, string? subject = "user-1", object? subjectId = null) =>
        Sign(new SigningCredentials(new ECDsaSecurityKey(key) { KeyId = "issuer-key" }, SecurityAlgorithms.EcdsaSha256),
            issuer, includeEvents, typ, audience, subject, subjectId);

    private static string Sign(SigningCredentials credentials, string issuer, bool includeEvents = true,
        string? typ = "secevent+jwt", string audience = Audience, string? subject = "user-1", object? subjectId = null)
    {
        var claims = new Dictionary<string, object>
        {
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        };
        if (subject is not null)
        {
            claims["sub"] = subject;
        }

        if (subjectId is not null)
        {
            claims["sub_id"] = subjectId;
        }

        if (includeEvents)
        {
            claims["events"] = new Dictionary<string, object> { [SessionRevoked] = new Dictionary<string, object>() };
        }

        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            TokenType = typ,
            Issuer = issuer,
            Audience = audience,
            Claims = claims,
            SigningCredentials = credentials
        });
    }

    private sealed class MetadataHandler(ECDsa key) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(new ECDsaSecurityKey(key));
            var body = request.RequestUri.AbsolutePath == "/jwks"
                ? $$"""{"keys":[{"kty":"EC","crv":"P-256","kid":"issuer-key","x":"{{jwk.X}}","y":"{{jwk.Y}}"}]}"""
                : $$"""{"issuer":"{{Issuer}}","jwks_uri":"https://idp.example.test/jwks"}""";
            return Task.FromResult(new HttpResponseMessage { Content = new StringContent(body) });
        }
    }

    private sealed class FixedConfigurationManager(OpenIdConnectConfiguration config)
        : IConfigurationManager<OpenIdConnectConfiguration>
    {
        public Task<OpenIdConnectConfiguration> GetConfigurationAsync(CancellationToken cancel) => Task.FromResult(config);

        public void RequestRefresh()
        {
        }
    }
}
