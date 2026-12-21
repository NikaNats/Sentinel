using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;
using Sentinel.AspNetCore.Middleware;
using Sentinel.AspNetCore.Stores;
using Sentinel.DPoP;
using Sentinel.Security.Abstractions.DPoP;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Abstractions.Nonce;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Abstractions.Pqc;
using Sentinel.Security.Abstractions.Results;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     Edge paths of the DPoP middleware: header shapes, the independent signature guard used for
///     third-party validators, nonce challenges and fail-closed behaviour when a store is down.
/// </summary>
public sealed class DpopValidationMiddlewareEdgeTests : IDisposable
{
    private const string Host = "api.sentinel.io";
    private const string Path = "/resource";
    private const string Url = $"https://{Host}{Path}";
    private readonly ECDsa _ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly string _jwkJson;
    private readonly FakeNonceStore _nonces = new();
    private readonly StubValidator _validator = new();
    private bool _nextCalled;

    public DpopValidationMiddlewareEdgeTests()
    {
        var p = _ecdsa.ExportParameters(false);
        _jwkJson =
            $"{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{Base64UrlEncoder.Encode(p.Q.X)}\",\"y\":\"{Base64UrlEncoder.Encode(p.Q.Y)}\"}}";
    }

    public void Dispose() => _ecdsa.Dispose();

    private DpopValidationMiddleware CreateMiddleware(IDpopThumbprintComputer? thumbprints = null,
        int nextStatus = StatusCodes.Status200OK) =>
        new(ctx =>
            {
                _nextCalled = true;
                ctx.Response.StatusCode = nextStatus;
                return Task.CompletedTask;
            },
            thumbprints ?? new FixedThumbprintComputer("tp"),
            TimeProvider.System,
            new L1AntiFloodCache(TimeProvider.System, TimeSpan.FromSeconds(3)),
            NullLogger<DpopValidationMiddleware>.Instance,
            Microsoft.Extensions.Options.Options.Create(new DPoPOptions
            {
                AllowedAlgorithms = ["ES256", "PS256", "ML-DSA-65"]
            }));

    private static DefaultHttpContext CreateContext(string? authorization, string? proof,
        IServiceProvider? services = null)
    {
        var context = new DefaultHttpContext
        {
            RequestServices = services ?? new ServiceCollection().BuildServiceProvider()
        };
        context.Request.Scheme = "https";
        context.Request.Host = new HostString(Host);
        context.Request.Path = Path;
        context.Request.Method = HttpMethods.Get;
        if (authorization is not null)
        {
            context.Request.Headers.Authorization = authorization;
        }

        if (proof is not null)
        {
            context.Request.Headers["DPoP"] = proof;
        }

        context.Response.Body = new MemoryStream();
        return context;
    }

    private static string Encode(string json) => Base64UrlEncoder.Encode(json);

    private static string PayloadJson() =>
        $"{{\"jti\":\"{Guid.NewGuid():N}\",\"htm\":\"GET\",\"htu\":\"{Url}\",\"iat\":{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}}}";

    private static string Unsigned(string headerJson) => $"{Encode(headerJson)}.{Encode(PayloadJson())}.c2ln";

    private string Signed(string typ = "dpop+jwt")
    {
        var input = $"{Encode($"{{\"alg\":\"ES256\",\"typ\":\"{typ}\",\"jwk\":{_jwkJson}}}")}.{Encode(PayloadJson())}";
        var signature = _ecdsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256);
        return $"{input}.{Base64UrlEncoder.Encode(signature)}";
    }

    private void AssertRejected(HttpContext context, string wwwAuthenticateError)
    {
        _nextCalled.Should().BeFalse("a rejected proof must never reach the endpoint");
        context.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        context.Response.Headers.WWWAuthenticate.ToString().Should().Contain($"error=\"{wwwAuthenticateError}\"");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Bearer some-token")]
    public async Task RequestsWithoutDpopSchemeAreLeftToTheNextMiddleware(string? authorization)
    {
        var context = CreateContext(authorization, null);

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        _nextCalled.Should().BeTrue();
        _validator.Calls.Should().Be(0);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    public async Task DpopTokenWithoutProofIsRejected(string? proof)
    {
        var context = CreateContext("DPoP access-token", proof);

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        AssertRejected(context, "missing_dpop_proof");
        context.Response.Headers.WWWAuthenticate.ToString().Should().NotContain("algs=");
        _validator.Calls.Should().Be(0);
    }

    [Fact]
    public async Task ProofWithoutEmbeddedKeyIsRejected()
    {
        var context = CreateContext("DPoP access-token", Unsigned("{\"alg\":\"ES256\",\"typ\":\"dpop+jwt\"}"));

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        AssertRejected(context, "invalid_dpop_proof");
        _validator.Calls.Should().Be(0);
    }

    [Fact]
    public async Task ProofWhoseKeyCannotBeThumbprintedIsRejected()
    {
        var context = CreateContext("DPoP access-token", Signed());

        await CreateMiddleware(new ThrowingThumbprintComputer()).InvokeAsync(context, _validator, _nonces);

        AssertRejected(context, "invalid_dpop_proof");
        _validator.Calls.Should().Be(0);
    }

    [Fact]
    public async Task ValidSignatureReachesTheThirdPartyValidatorAndTheEndpoint()
    {
        var context = CreateContext("DPoP access-token", Signed());

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        _nextCalled.Should().BeTrue();
        _validator.Calls.Should().Be(1);
        _validator.LastRequest!.AccessToken.Should().Be("access-token");
        _validator.LastRequest.HttpUri.Should().Be(new Uri(Url));
        context.Items["dpop.jkt"].Should().Be("tp");
    }

    [Theory]
    // Wrong typ, although the signature itself is valid.
    [InlineData("typ")]
    // Symmetric key confusion.
    [InlineData("{\"alg\":\"ES256\",\"typ\":\"dpop+jwt\",\"jwk\":{\"kty\":\"oct\",\"k\":\"AAAA\"}}")]
    // Private key material in the header.
    [InlineData("{\"alg\":\"ES256\",\"typ\":\"dpop+jwt\",\"jwk\":{\"kty\":\"EC\",\"d\":\"AAAA\"}}")]
    // ML-DSA keys without a usable public key.
    [InlineData("{\"alg\":\"ML-DSA-65\",\"typ\":\"dpop+jwt\",\"jwk\":{\"kty\":\"ML-DSA\"}}")]
    [InlineData("{\"alg\":\"ML-DSA-65\",\"typ\":\"dpop+jwt\",\"jwk\":{\"kty\":\"ML-DSA\",\"x\":\" \"}}")]
    [InlineData("{\"alg\":\"ML-DSA-65\",\"typ\":\"dpop+jwt\",\"jwk\":{\"kty\":\"ML-DSA\",\"x\":\"a\"}}")]
    [InlineData("{\"alg\":\"ML-DSA-65\",\"typ\":\"dpop+jwt\",\"jwk\":{\"kty\":\"ML-DSA\",\"x\":42}}")]
    // An EC key that cannot be parsed at all.
    [InlineData("{\"alg\":\"ES256\",\"typ\":\"dpop+jwt\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"!\",\"y\":\"!\"}}")]
    // Unsigned proof for a well-formed key.
    [InlineData("forged")]
    public async Task SignatureGuardRejectsBeforeAThirdPartyValidatorSeesTheProof(string headerOrCase)
    {
        var proof = headerOrCase switch
        {
            "typ" => Signed("jwt"),
            "forged" => Unsigned($"{{\"alg\":\"ES256\",\"typ\":\"dpop+jwt\",\"jwk\":{_jwkJson}}}"),
            _ => Unsigned(headerOrCase)
        };
        var context = CreateContext("DPoP access-token", proof);

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        AssertRejected(context, "invalid_dpop_proof");
        _validator.Calls.Should().Be(0);
        _nonces.Lookups.Should().Be(0, "an unauthenticated proof must not cause a store lookup");
    }

    [Fact]
    public async Task MlDsaProofUsesTheRegisteredVerifierAndFailsClosedWhenItRejects()
    {
        var verifier = new RecordingMlDsaVerifier();
        var services = new ServiceCollection().AddSingleton<IMlDsaSignatureVerifier>(verifier).BuildServiceProvider();
        var jwk = $"{{\"kty\":\"ML-DSA\",\"x\":\"{Base64UrlEncoder.Encode(new byte[1952])}\"}}";
        var context = CreateContext("DPoP access-token",
            Unsigned($"{{\"alg\":\"ML-DSA-65\",\"typ\":\"dpop+jwt\",\"jwk\":{jwk}}}"), services);

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        AssertRejected(context, "invalid_dpop_proof");
        verifier.Calls.Should().Be(1);
        _validator.Calls.Should().Be(0);
    }

    [Fact]
    public async Task NonceChallengeFromTheValidatorIssuesAFreshNonce()
    {
        _validator.Result = SecurityResultFactory.Failure<DpopValidationSuccess>("use_dpop_nonce");
        var context = CreateContext("DPoP access-token", Signed());

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        AssertRejected(context, "use_dpop_nonce");
        var issued = context.Response.Headers["DPoP-Nonce"].ToString();
        issued.Should().NotBeNullOrWhiteSpace();
        _nonces.Stored.Should().ContainKey("tp").WhoseValue.Should().Be(issued);
    }

    [Fact]
    public async Task OtherValidatorFailuresDoNotIssueANonce()
    {
        _validator.Result = SecurityResultFactory.Failure<DpopValidationSuccess>("htu_mismatch");
        var context = CreateContext("DPoP access-token", Signed());

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        AssertRejected(context, "invalid_dpop_proof");
        context.Response.Headers.ContainsKey("DPoP-Nonce").Should().BeFalse();
        _nonces.Stored.Should().BeEmpty();
    }

    [Fact]
    public async Task RotatedNonceIsNotIssuedOnAnErrorResponse()
    {
        var context = CreateContext("DPoP access-token", Signed());
        var response = new CallbackResponseFeature();
        context.Features.Set<IHttpResponseFeature>(response);

        await CreateMiddleware(nextStatus: StatusCodes.Status500InternalServerError)
            .InvokeAsync(context, _validator, _nonces);
        await response.FireOnStartingAsync();

        _nextCalled.Should().BeTrue();
        _nonces.Stored.Should().BeEmpty();
        context.Response.Headers.ContainsKey("DPoP-Nonce").Should().BeFalse();
    }

    [Fact]
    public async Task RotatedNonceIsStoredAndIssuedOnSuccess()
    {
        var context = CreateContext("DPoP access-token", Signed());
        var response = new CallbackResponseFeature();
        context.Features.Set<IHttpResponseFeature>(response);

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);
        await response.FireOnStartingAsync();

        _nonces.Stored["tp"].Should().Be("rotated-nonce");
        context.Response.Headers["DPoP-Nonce"].ToString().Should().Be("rotated-nonce");
    }

    [Fact]
    public async Task StoreOutageWhileRotatingTheNonceDoesNotBreakAnAlreadyAuthorizedResponse()
    {
        var context = CreateContext("DPoP access-token", Signed());
        var response = new CallbackResponseFeature();
        context.Features.Set<IHttpResponseFeature>(response);

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);
        _nonces.FailWrites = true;
        var act = () => response.FireOnStartingAsync();

        await act.Should().NotThrowAsync();
        context.Response.Headers.ContainsKey("DPoP-Nonce").Should().BeFalse();
    }

    [Fact]
    public async Task StoreOutageDuringValidationFailsClosedWith503()
    {
        _nonces.FailReads = true;
        var context = CreateContext("DPoP access-token", Signed());

        await CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        _nextCalled.Should().BeFalse();
        context.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers.RetryAfter.ToString().Should().Be("5");
        context.Features.Get<SecurityInfrastructureException>().Should().NotBeNull();
        context.Response.Body.Length.Should().BePositive();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ClientDisconnectWhileWritingThe503IsSwallowed(bool cancelled)
    {
        _nonces.FailReads = true;
        var context = CreateContext("DPoP access-token", Signed());
        context.Response.Body = new FailingStream(cancelled
            ? new OperationCanceledException()
            : new IOException("connection reset"));

        var act = () => CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        await act.Should().NotThrowAsync();
        context.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ClientDisconnectWhileWritingThe401IsSwallowed(bool cancelled)
    {
        var context = CreateContext("DPoP access-token", null);
        context.Response.Body = new FailingStream(cancelled
            ? new OperationCanceledException()
            : new IOException("connection reset"));

        var act = () => CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        await act.Should().NotThrowAsync();
        context.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    public async Task ClientDisconnectDuringFailurePaddingIsSwallowed()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var context = CreateContext("DPoP access-token", null);
        context.RequestAborted = cts.Token;

        var act = () => CreateMiddleware().InvokeAsync(context, _validator, _nonces);

        await act.Should().NotThrowAsync();
        context.Response.Body.Length.Should().Be(0);
    }

    private sealed class FixedThumbprintComputer(string value) : IDpopThumbprintComputer
    {
        public string Compute(JsonElement jwk) => value;
    }

    private sealed class ThrowingThumbprintComputer : IDpopThumbprintComputer
    {
        public string Compute(JsonElement jwk) => throw new InvalidOperationException("unsupported key");
    }

    private sealed class StubValidator : IDpopProofValidator
    {
        public int Calls { get; private set; }
        public DpopValidationRequest? LastRequest { get; private set; }

        public SecurityResult<DpopValidationSuccess> Result { get; set; } =
            SecurityResultFactory.Create(new DpopValidationSuccess("rotated-nonce", "tp"));

        public Task<SecurityResult<DpopValidationSuccess>> ValidateAsync(DpopValidationRequest request,
            CancellationToken cancellationToken = default)
        {
            Calls++;
            LastRequest = request;
            return Task.FromResult(Result);
        }
    }

    private sealed class FakeNonceStore : IDpopNonceStore
    {
        public Dictionary<string, string> Stored { get; } = [];
        public int Lookups { get; private set; }
        public bool FailReads { get; set; }
        public bool FailWrites { get; set; }

        public Task<string?> GetNonceAsync(string thumbprint, CancellationToken cancellationToken = default)
        {
            Lookups++;
            if (FailReads)
            {
                throw new NonceStoreUnavailableException("nonce store is down");
            }

            return Task.FromResult(Stored.GetValueOrDefault(thumbprint));
        }

        public Task SetNonceAsync(string thumbprint, string nonce, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default)
        {
            if (FailWrites)
            {
                throw new NonceStoreUnavailableException("nonce store is down");
            }

            Stored[thumbprint] = nonce;
            return Task.CompletedTask;
        }

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<bool> ConsumeNonceIfMatchesAsync(string thumbprint, string expectedNonce,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(Stored.Remove(thumbprint, out var current) && current == expectedNonce);
    }

    private sealed class RecordingMlDsaVerifier : IMlDsaSignatureVerifier
    {
        public int Calls { get; private set; }

        public bool Verify(string algorithm, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> input,
            ReadOnlySpan<byte> signature)
        {
            Calls++;
            return false;
        }
    }

    private sealed class CallbackResponseFeature : IHttpResponseFeature
    {
        private readonly List<(Func<object, Task> Callback, object State)> _callbacks = [];

        public int StatusCode { get; set; } = 200;
        public string? ReasonPhrase { get; set; }
        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();
        public Stream Body { get; set; } = new MemoryStream();
        public bool HasStarted => false;

        public void OnStarting(Func<object, Task> callback, object state) => _callbacks.Add((callback, state));

        public void OnCompleted(Func<object, Task> callback, object state)
        {
        }

        public async Task FireOnStartingAsync()
        {
            foreach (var (callback, state) in _callbacks)
            {
                await callback(state);
            }
        }
    }

    private sealed class FailingStream(Exception error) : MemoryStream
    {
        public override void Write(byte[] buffer, int offset, int count) => throw error;

        public override void Write(ReadOnlySpan<byte> buffer) => throw error;

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Task.FromException(error);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default) => ValueTask.FromException(error);
    }
}
