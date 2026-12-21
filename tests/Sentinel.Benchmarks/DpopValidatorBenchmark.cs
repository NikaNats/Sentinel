using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Order;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sentinel.DPoP;
using Sentinel.Security.Abstractions.DPoP;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Results;

namespace Sentinel.Benchmarks;

[MemoryDiagnoser]
[Orderer(SummaryOrderPolicy.FastestToSlowest)]
[RankColumn]
public class DpopValidatorBenchmark : IDisposable
{
    private bool _disposed;
    private ECDsa? _ecdsa;
    private readonly JsonWebTokenHandler _handler = new();
    private string? _proof;
    private FastInMemoryJtiCache? _replayCache;
    private TokenValidationParameters? _signatureOnly;
    private DpopValidationRequest? _request;
    private DpopProofValidator? _validator;

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (_disposed)
        {
            return;
        }

        if (disposing)
        {
            _ecdsa?.Dispose();
        }

        _disposed = true;
    }

    [GlobalSetup]
    public void GlobalSetup()
    {
        _ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var securityKey = new ECDsaSecurityKey(_ecdsa) { KeyId = "benchmark-key" };

        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(securityKey);
        var jwkObject = new Dictionary<string, object>
        {
            ["kty"] = jwk.Kty!,
            ["crv"] = jwk.Crv!,
            ["x"] = jwk.X!,
            ["y"] = jwk.Y!
        };

        var proof = CreateDpopProof(securityKey, jwkObject);
        _proof = proof;
        _signatureOnly = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            RequireExpirationTime = false,
            IssuerSigningKey = new ECDsaSecurityKey(ECDsa.Create(_ecdsa.ExportParameters(false))),
            ValidTypes = ["dpop+jwt"]
        };

        _replayCache = new FastInMemoryJtiCache();

        var options = Options.Create(new DPoPOptions
        {
            ProofLifetimeSeconds = 300,
            AllowedClockSkewSeconds = 60,
            AllowedAlgorithms = [SecurityAlgorithms.EcdsaSha256]
        });

        _validator = new DpopProofValidator(_replayCache, options);
        _request = new DpopValidationRequest(proof, "POST", new Uri("https://api.sentinel.io/v1/auth"));

        // Fail fast if the fixture is wrong, so a rejected proof is never reported as a fast validation.
        if (!_validator.ValidateAsync(_request, CancellationToken.None).GetAwaiter().GetResult().IsSuccess)
        {
            throw new InvalidOperationException("The benchmark DPoP proof must validate successfully.");
        }
    }

    /// <summary>
    ///     The minimum a hand-written check needs: parse the proof and verify its signature with the embedded key.
    ///     It does not check htm, htu, iat, jti, the algorithm allow-list or the key binding.
    /// </summary>
    [Benchmark(Baseline = true, Description = "Signature only (JsonWebTokenHandler)")]
    public async Task<bool> ValidateSignatureOnly()
    {
        var result = await _handler.ValidateTokenAsync(_proof!, _signatureOnly!);
        return result.IsValid;
    }

    [Benchmark(Description = "DPoP Proof Cryptographic Validation")]
    public async Task<SecurityResult<DpopValidationSuccess>> ValidateDpopProof()
    {
        return await _validator!.ValidateAsync(_request!, CancellationToken.None);
    }

    private static string CreateDpopProof(ECDsaSecurityKey securityKey, Dictionary<string, object> jwkObject)
    {
        var handler = new JsonWebTokenHandler();
        var descriptor = new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object>
            {
                ["jti"] = Guid.NewGuid().ToString("N"),
                ["htm"] = "POST",
                ["htu"] = "https://api.sentinel.io/v1/auth",
                ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            },
            SigningCredentials = new SigningCredentials(securityKey, SecurityAlgorithms.EcdsaSha256),
            TokenType = "dpop+jwt",
            AdditionalHeaderClaims = new Dictionary<string, object>
            {
                ["jwk"] = jwkObject
            }
        };
        return handler.CreateToken(descriptor);
    }

    /// <summary>
    ///     Accepts every jti so the same proof can be validated repeatedly. The replay store's own cost
    ///     (one Redis round trip in production) is deliberately excluded from this measurement.
    /// </summary>
    private sealed class FastInMemoryJtiCache : IJtiReplayCache
    {
        public Task<bool> TryMarkUsedAsync(string jti, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) => Task.FromResult(true);

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
