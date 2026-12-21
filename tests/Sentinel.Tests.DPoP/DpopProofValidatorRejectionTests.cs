using System.Text;
using Microsoft.Extensions.Options;
using Xunit;

namespace Sentinel.Tests.DPoP;

/// <summary>
///     Rejection paths of the proof validator that need hand-built proofs: each test removes or
///     corrupts exactly one element of an otherwise valid proof and expects the specific error.
/// </summary>
public sealed class DpopProofValidatorRejectionTests : IDisposable
{
    private const string Url = "https://api.io/resource";
    private readonly ECDsa _ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly string _jwkJson;
    private readonly RecordingReplayCache _replayCache = new();
    private readonly DpopProofValidator _validator;

    public DpopProofValidatorRejectionTests()
    {
        var p = _ecdsa.ExportParameters(false);
        _jwkJson =
            $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{Base64UrlEncoder.Encode(p.Q.X)}\",\"y\":\"{Base64UrlEncoder.Encode(p.Q.Y)}\"}}";
        _validator = CreateValidator();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _ecdsa.Dispose();

    private DpopProofValidator CreateValidator(IDpopThumbprintComputer? thumbprints = null) =>
        new(_replayCache,
            Options.Create(new DPoPOptions
            {
                ProofLifetimeSeconds = 60,
                AllowedClockSkewSeconds = 5,
                RequireNonce = false,
                AllowedAlgorithms = ["ES256", "PS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
            }),
            thumbprints);

    private static string Payload(bool jti = true, string? htu = Url, bool iat = true, string? ath = null)
    {
        var parts = new List<string> { "\"htm\":\"GET\"" };
        if (jti)
        {
            parts.Add($"\"jti\":\"{Guid.NewGuid():N}\"");
        }

        if (htu is not null)
        {
            parts.Add($"\"htu\":\"{htu}\"");
        }

        if (iat)
        {
            parts.Add($"\"iat\":{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}");
        }

        if (ath is not null)
        {
            parts.Add($"\"ath\":\"{ath}\"");
        }

        return "{" + string.Join(",", parts) + "}";
    }

    private string Sign(string headerJson, string payloadJson)
    {
        var signingInput = $"{Base64UrlEncoder.Encode(headerJson)}.{Base64UrlEncoder.Encode(payloadJson)}";
        var signature = _ecdsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256);
        return $"{signingInput}.{Base64UrlEncoder.Encode(signature)}";
    }

    private string SignedProof(string payloadJson) =>
        Sign($"{{\"alg\":\"ES256\",\"typ\":\"dpop+jwt\",\"jwk\":{_jwkJson}}}", payloadJson);

    private static string Unsigned(string alg, string jwkJson) =>
        $"{Base64UrlEncoder.Encode($"{{\"alg\":\"{alg}\",\"typ\":\"dpop+jwt\",\"jwk\":{jwkJson}}}")}.{Base64UrlEncoder.Encode(Payload())}.c2ln";

    private static string AccessToken(string payloadJson) =>
        $"{Base64UrlEncoder.Encode("{\"alg\":\"ES256\",\"typ\":\"at+jwt\"}")}.{Base64UrlEncoder.Encode(payloadJson)}.c2ln";

    private static string Ath(string accessToken) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));

    private async Task AssertRejectedAsync(string proof, string error, string? accessToken = null,
        DpopProofValidator? validator = null)
    {
        var result = await (validator ?? _validator).ValidateAsync(
            new DpopValidationRequest(proof, "GET", new Uri(Url), accessToken), Ct);

        result.IsSuccess.Should().BeFalse();
        result.ErrorMessage.Should().Be(error);
        _replayCache.Calls.Should().Be(0, "a rejected proof must never consume a replay entry");
    }

    [Fact]
    public async Task HandBuiltProofIsAcceptedSoRejectionsAreNotArtifactsOfTheBuilder()
    {
        var result = await _validator.ValidateAsync(
            new DpopValidationRequest(SignedProof(Payload()), "GET", new Uri(Url)), Ct);

        result.IsSuccess.Should().BeTrue(result.ErrorMessage);
        _replayCache.Calls.Should().Be(1);
    }

    [Fact]
    public Task HeaderThatIsNotAJwtIsRejected() => AssertRejectedAsync("this is not a jwt", "invalid_dpop");

    [Theory]
    [InlineData("RS256")]
    [InlineData("HS256")]
    [InlineData("none")]
    public Task AlgorithmOutsideTheAllowListIsRejected(string alg) =>
        AssertRejectedAsync(Unsigned(alg, _jwkJson), "unsupported_algorithm");

    [Fact]
    public Task JwkWithoutKeyTypeIsRejected() =>
        AssertRejectedAsync(Unsigned("ES256", "{\"crv\":\"P-256\"}"), "invalid_jwk");

    [Theory]
    [InlineData("ES256", "RSA")]
    [InlineData("PS256", "EC")]
    [InlineData("ES256", "ML-DSA")]
    [InlineData("ML-DSA-65", "EC")]
    [InlineData("ES256", "OKP")]
    [InlineData("ES256", "oct")]
    public Task KeyTypeThatDoesNotBelongToTheAlgorithmIsRejected(string alg, string kty) =>
        AssertRejectedAsync(Unsigned(alg, $"{{\"kty\":\"{kty}\"}}"), "unsupported_algorithm");

    [Theory]
    [InlineData("{\"kty\":\"ML-DSA\"}")]
    [InlineData("{\"kty\":\"ML-DSA\",\"x\":\" \"}")]
    public Task MlDsaJwkWithoutPublicKeyIsRejected(string jwk) =>
        AssertRejectedAsync(Unsigned("ML-DSA-65", jwk), "invalid_jwk");

    [Theory]
    [InlineData("ML-DSA-44", 1312)]
    [InlineData("ML-DSA-65", 1952)]
    [InlineData("ML-DSA-87", 2592)]
    public Task MlDsaProofFailsClosedWhenNoVerifierIsInstalled(string alg, int keySize) =>
        AssertRejectedAsync(
            Unsigned(alg, $"{{\"kty\":\"ML-DSA\",\"x\":\"{Base64UrlEncoder.Encode(new byte[keySize])}\"}}"),
            "invalid_signature");

    [Theory]
    [InlineData("ML-DSA-44", 1952)]
    [InlineData("ML-DSA-87", 1312)]
    public Task MlDsaKeyOfAnotherParameterSetIsRejected(string alg, int keySize) =>
        AssertRejectedAsync(
            Unsigned(alg, $"{{\"kty\":\"ML-DSA\",\"x\":\"{Base64UrlEncoder.Encode(new byte[keySize])}\"}}"),
            "invalid_jwk");

    [Fact]
    public Task ProofWithoutJtiIsRejected() => AssertRejectedAsync(SignedProof(Payload(jti: false)), "missing_jti");

    [Fact]
    public Task ProofWithoutHtuIsRejected() => AssertRejectedAsync(SignedProof(Payload(htu: null)), "htu_mismatch");

    [Theory]
    [InlineData(" ")]
    [InlineData("/relative/path")]
    public Task ProofWithUnusableHtuIsRejected(string htu) =>
        AssertRejectedAsync(SignedProof(Payload(htu: htu)), "htu_mismatch");

    [Fact]
    public Task ProofWithoutIatIsRejected() => AssertRejectedAsync(SignedProof(Payload(iat: false)), "missing_iat");

    [Fact]
    public Task KeyWithoutThumbprintIsRejected() =>
        AssertRejectedAsync(SignedProof(Payload()), "unsupported_key_type",
            validator: CreateValidator(new EmptyThumbprintComputer()));

    [Theory]
    [InlineData(" ")]
    [InlineData("opaque-reference-token")]
    public Task AccessTokenThatIsNotAJwtIsRejected(string accessToken) =>
        AssertRejectedAsync(SignedProof(Payload()), "invalid_access_token", accessToken);

    [Theory]
    [InlineData("{\"sub\":\"alice\"}")]
    [InlineData("{\"sub\":\"alice\",\"cnf\":{\"x5t#S256\":\"abc\"}}")]
    [InlineData("{\"sub\":\"alice\",\"cnf\":{\"jkt\":\" \"}}")]
    public Task AccessTokenWithoutKeyBindingIsRejected(string accessTokenPayload)
    {
        var accessToken = AccessToken(accessTokenPayload);
        return AssertRejectedAsync(SignedProof(Payload(ath: Ath(accessToken))), "missing_cnf_jkt", accessToken);
    }

    [Fact]
    public Task AccessTokenBoundToAnotherKeyIsRejected()
    {
        var accessToken = AccessToken("{\"sub\":\"alice\",\"cnf\":{\"jkt\":\"bm90LXRoaXMta2V5\"}}");
        return AssertRejectedAsync(SignedProof(Payload(ath: Ath(accessToken))), "jkt_mismatch", accessToken);
    }

    [Fact]
    public async Task AccessTokenBoundToTheProofKeyIsAccepted()
    {
        using var json = JsonDocument.Parse(_jwkJson);
        var thumbprint = new DpopThumbprintComputer().Compute(json.RootElement);
        var accessToken = AccessToken($"{{\"sub\":\"alice\",\"cnf\":{{\"jkt\":\"{thumbprint}\"}}}}");

        var result = await _validator.ValidateAsync(
            new DpopValidationRequest(SignedProof(Payload(ath: Ath(accessToken))), "GET", new Uri(Url), accessToken),
            Ct);

        result.IsSuccess.Should().BeTrue(result.ErrorMessage);
        result.Value.Thumbprint.Should().Be(thumbprint);
    }

    private sealed class EmptyThumbprintComputer : IDpopThumbprintComputer
    {
        public string Compute(JsonElement jwk) => string.Empty;
    }

    private sealed class RecordingReplayCache : IJtiReplayCache
    {
        public int Calls { get; private set; }

        public Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult(true);
        }

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
