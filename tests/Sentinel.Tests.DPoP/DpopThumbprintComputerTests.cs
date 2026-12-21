using System.Text;
using Xunit;

namespace Sentinel.Tests.DPoP;

/// <summary>
///     Tests for DPoP thumbprint computation per RFC 7638.
///     Ensures stable, deterministic thumbprints from public keys.
/// </summary>
public class DpopThumbprintComputerTests
{
    private readonly DpopThumbprintComputer _computer = new();

    [Fact]
    public void Compute_WithValidEcKey_ReturnsBase64UrlThumbprint()
    {
        // Arrange - RFC 7638 example EC public key
        var jwkJson = """
                      {
                          "kty": "EC",
                          "crv": "P-256",
                          "x": "WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis",
                          "y": "y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE"
                      }
                      """;

        using var doc = JsonDocument.Parse(jwkJson);
        var jwk = doc.RootElement;

        // Act
        var thumbprint = _computer.Compute(jwk);

        // Assert
        thumbprint.Should().NotBeEmpty();
        thumbprint.Should().MatchRegex(@"^[A-Za-z0-9_-]+$"); // Base64url format
        thumbprint.Length.Should().BeGreaterThan(40); // SHA256 base64url is ~43 chars
    }

    [Fact]
    public void Compute_WithValidRsaKey_ReturnsBase64UrlThumbprint()
    {
        // Arrange - EC and RSA should produce different thumbprints
        var jwkJson = """
                      {
                          "kty": "RSA",
                          "e": "AQAB",
                          "n": "xjlCRBqkQtpMxANV0T2c6l9Pnq9pPWpbXJ9m5P5DzK9mZ5xQ6Z9vJ5yK9vR9xK5Z4xL8dD3Z7zA2V8xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV9xV"
                      }
                      """;

        using var doc = JsonDocument.Parse(jwkJson);
        var jwk = doc.RootElement;

        // Act
        var thumbprint = _computer.Compute(jwk);

        // Assert
        thumbprint.Should().NotBeEmpty();
        thumbprint.Should().MatchRegex(@"^[A-Za-z0-9_-]+$");
    }

    [Fact]
    public void Compute_WithMlDsaKey_ReturnsBase64UrlThumbprint()
    {
        // Arrange - ML-DSA post-quantum key
        var jwkJson = """
                      {
                          "kty": "ML-DSA",
                          "x": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrst"
                      }
                      """;

        using var doc = JsonDocument.Parse(jwkJson);
        var jwk = doc.RootElement;

        // Act
        var thumbprint = _computer.Compute(jwk);

        // Assert
        thumbprint.Should().NotBeEmpty();
        thumbprint.Should().MatchRegex(@"^[A-Za-z0-9_-]+$");
    }

    [Fact]
    public void Compute_WithInvalidKeyType_ReturnsEmptyString()
    {
        // Arrange - Unsupported key type
        var jwkJson = """
                      {
                          "kty": "UNSUPPORTED",
                          "value": "test"
                      }
                      """;

        using var doc = JsonDocument.Parse(jwkJson);
        var jwk = doc.RootElement;

        // Act
        var thumbprint = _computer.Compute(jwk);

        // Assert
        thumbprint.Should().BeEmpty();
    }

    [Fact]
    public void Compute_WithMissingRequiredProperties_ReturnsEmptyString()
    {
        // Arrange - EC key missing required properties
        var jwkJson = """
                      {
                          "kty": "EC",
                          "crv": "P-256"
                      }
                      """;

        using var doc = JsonDocument.Parse(jwkJson);
        var jwk = doc.RootElement;

        // Act
        var thumbprint = _computer.Compute(jwk);

        // Assert
        thumbprint.Should().BeEmpty();
    }

    [Fact]
    public void Compute_Deterministic_SameInputProducesSameThumbprint()
    {
        // Arrange
        var jwkJson = """
                      {
                          "kty": "EC",
                          "crv": "P-256",
                          "x": "WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis",
                          "y": "y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE"
                      }
                      """;

        using var doc1 = JsonDocument.Parse(jwkJson);
        using var doc2 = JsonDocument.Parse(jwkJson);

        // Act
        var thumbprint1 = _computer.Compute(doc1.RootElement);
        var thumbprint2 = _computer.Compute(doc2.RootElement);

        // Assert
        thumbprint1.Should().Be(thumbprint2);
    }

    /// <summary>
    ///     A thumbprint is the token's key binding, so its exact value matters. RSA is the RFC 7638 §3.1 vector; the EC
    ///     value was computed with the jose library and the ML-DSA value from its canonical JSON.
    /// </summary>
    [Theory]
    [InlineData(
        """{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}""",
        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")]
    [InlineData(
        """{"y":"y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE","x":"WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis","kty":"EC","crv":"P-256","use":"sig"}""",
        "qT5yKRo0isoECLGe0-hJJux4iMROawVfs8LFcQ2Aveo")]
    [InlineData(
        """{"x":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrst","kty":"ML-DSA","alg":"ML-DSA-65"}""",
        "91XjjXATgKXGTo8JdCITd_F--13FOHr7uQSSml6T-E4")]
    public void Compute_ReturnsTheExactThumbprint(string jwk, string expected)
    {
        using var doc = JsonDocument.Parse(jwk);

        _computer.Compute(doc.RootElement).Should().Be(expected);
    }

    [Theory]
    [InlineData("""{"kty":"EC","crv":null,"x":null,"y":null}""", """{"crv":"","kty":"EC","x":"","y":""}""")]
    [InlineData("""{"kty":"RSA","e":null,"n":null}""", """{"e":"","kty":"RSA","n":""}""")]
    [InlineData("""{"kty":"ML-DSA","x":null}""", """{"kty":"ML-DSA","x":""}""")]
    public void Compute_TreatsNullMembersAsEmpty(string jwk, string canonical)
    {
        using var doc = JsonDocument.Parse(jwk);

        _computer.Compute(doc.RootElement).Should()
            .Be(Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))));
    }

    [Theory]
    [InlineData("""{"kty":"OKP","crv":"Ed25519","x":"a","y":"b"}""")]
    [InlineData("""{"kty":"oct","e":"AQAB","n":"a"}""")]
    [InlineData("""{"kty":"oct","x":"a"}""")]
    [InlineData("""{"crv":"P-256","x":"a","y":"b"}""")]
    [InlineData("""{"kty":"EC","x":"a","y":"b"}""")]
    [InlineData("""{"kty":"EC","crv":"P-256","y":"b"}""")]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"a"}""")]
    [InlineData("""{"kty":"RSA","n":"a"}""")]
    [InlineData("""{"kty":"RSA","e":"AQAB"}""")]
    [InlineData("""{"kty":"ML-DSA"}""")]
    public void Compute_ReturnsEmpty_WhenTheKeyTypeAndItsMembersDoNotMatch(string jwk)
    {
        using var doc = JsonDocument.Parse(jwk);

        _computer.Compute(doc.RootElement).Should().BeEmpty();
    }
}
