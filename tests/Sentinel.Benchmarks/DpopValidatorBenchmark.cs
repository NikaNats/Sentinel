using System.Security.Cryptography;
using System.Text;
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
using MicrosoftOptions = Microsoft.IdentityModel.Dpop.DpopValidationOptions;
using MicrosoftValidator = Microsoft.IdentityModel.Dpop.DpopProofValidator;

namespace Sentinel.Benchmarks;

[MemoryDiagnoser]
[Orderer(SummaryOrderPolicy.FastestToSlowest)]
[RankColumn]
public class DpopValidatorBenchmark : IDisposable
{
    private bool _disposed;
    private ECDsa? _ecdsa;
    private readonly JsonWebTokenHandler _handler = new();
    private string? _accessToken;
    private readonly MicrosoftValidator _microsoftValidator = new();
    private MicrosoftOptions? _microsoftOptions;
    private string? _proof;
    private string? _thumbprint;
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

        _thumbprint = Base64UrlEncoder.Encode(securityKey.ComputeJwkThumbprint());
        _accessToken = _handler.CreateToken(new SecurityTokenDescriptor
        {
            SigningCredentials = new SigningCredentials(securityKey, SecurityAlgorithms.EcdsaSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = "alice",
                ["cnf"] = new Dictionary<string, string> { ["jkt"] = _thumbprint }
            }
        });
        var proof = CreateDpopProof(securityKey, jwkObject, _accessToken);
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
        _request = new DpopValidationRequest(proof, "POST", new Uri("https://api.sentinel.io/v1/auth"), _accessToken);
        _microsoftOptions = new MicrosoftOptions
        {
            MaxLifetimeInSeconds = 300,
            ClockSkewInSeconds = 60,
            AllowedSigningAlgorithms = new HashSet<string> { SecurityAlgorithms.EcdsaSha256 },
            JtiReplayCache = new AcceptAllMicrosoftReplayCache()
        };

        // Fail fast if the fixture is wrong, so a rejected proof is never reported as a fast validation.
        if (!_validator.ValidateAsync(_request, CancellationToken.None).GetAwaiter().GetResult().IsSuccess ||
            !ValidateWithMicrosoft().GetAwaiter().GetResult())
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

    [Benchmark(Description = "Sentinel DPoP proof validation")]
    public async Task<SecurityResult<DpopValidationSuccess>> ValidateDpopProof()
    {
        return await _validator!.ValidateAsync(_request!, CancellationToken.None);
    }

    /// <summary>The same proof, token and window through Microsoft's validator, also with an accept-all replay store.</summary>
    [Benchmark(Description = "Microsoft.IdentityModel.Dpop proof validation")]
    public async Task<bool> ValidateWithMicrosoft()
    {
        var result = await _microsoftValidator.ValidateAsync(
            _proof!, "POST", _request!.HttpUri, _accessToken!, _thumbprint, _microsoftOptions!, CancellationToken.None);
        return result.IsValid;
    }

    private static string CreateDpopProof(ECDsaSecurityKey securityKey, Dictionary<string, object> jwkObject,
        string accessToken)
    {
        var handler = new JsonWebTokenHandler();
        var descriptor = new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object>
            {
                ["jti"] = Guid.NewGuid().ToString("N"),
                ["htm"] = "POST",
                ["htu"] = "https://api.sentinel.io/v1/auth",
                ["ath"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken))),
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

    private sealed class AcceptAllMicrosoftReplayCache : Microsoft.IdentityModel.Dpop.IJtiReplayCache
    {
        public Task<bool> TryAddAsync(string jti, DateTimeOffset expiration, CancellationToken cancellationToken) =>
            Task.FromResult(true);
    }
}
