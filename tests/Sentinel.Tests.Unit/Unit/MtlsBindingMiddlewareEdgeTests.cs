using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using Sentinel.AspNetCore.Middleware;
using Sentinel.AspNetCore.Options;
using Sentinel.AspNetCore.Stores;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     Fail-closed paths of the certificate binding check that the scenario tests do not reach.
/// </summary>
public sealed class MtlsBindingMiddlewareEdgeTests : IDisposable
{
    private static readonly IPAddress Proxy = IPAddress.Parse("127.0.0.1");
    private static readonly IPAddress Outside = IPAddress.Parse("203.0.113.9");
    private readonly MtlsCertificateCache _cache = new();
    private readonly X509Certificate2 _cert = CreateCertificate("CN=edge-client");
    private bool _nextCalled;

    public void Dispose()
    {
        _cert.Dispose();
        _cache.Dispose();
    }

    private static X509Certificate2 CreateCertificate(string subject, int paddingBytes = 0)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (paddingBytes > 0)
        {
            request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.99999.1", new byte[paddingBytes], false));
        }

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(30));
    }

    private static string Thumbprint(X509Certificate2 cert) => Base64UrlEncoder.Encode(SHA256.HashData(cert.RawData));

    private MtlsBindingMiddleware CreateMiddleware(bool allowDirect = false, bool validateChain = false) =>
        new(_ =>
            {
                _nextCalled = true;
                return Task.CompletedTask;
            },
            NullLogger<MtlsBindingMiddleware>.Instance,
            Microsoft.Extensions.Options.Options.Create(new MtlsBindingOptions
            {
                AllowDirectConnection = allowDirect,
                TrustedProxies = ["127.0.0.1/32"],
                ValidateChain = validateChain
            }),
            _cache);

    private static DefaultHttpContext CreateContext(string cnfJson, IPAddress remote)
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        context.Connection.RemoteIpAddress = remote;
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "workload"), new Claim("cnf", cnfJson)], "test"));
        return context;
    }

    private static string Cnf(string thumbprint) => $"{{\"x5t#S256\":\"{thumbprint}\"}}";

    private static async Task<string> BodyAsync(HttpContext context)
    {
        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var reader = new StreamReader(context.Response.Body);
        return await reader.ReadToEndAsync();
    }

    private async Task AssertRejectedAsync(HttpContext context, string detail)
    {
        _nextCalled.Should().BeFalse();
        context.Response.StatusCode.Should().Be(StatusCodes.Status403Forbidden);
        (await BodyAsync(context)).Should().Contain(detail);
    }

    [Fact]
    public async Task TrustedProxyThatForwardsNoCertificateIsRejected()
    {
        var context = CreateContext(Cnf(Thumbprint(_cert)), Proxy);

        await CreateMiddleware().InvokeAsync(context);

        await AssertRejectedAsync(context, "Missing required client certificate");
    }

    [Fact]
    public async Task DuplicatedCertificateHeaderIsRejected()
    {
        var context = CreateContext(Cnf(Thumbprint(_cert)), Proxy);
        var encoded = Convert.ToBase64String(_cert.RawData);
        context.Request.Headers["X-Client-Cert"] = new StringValues([encoded, encoded]);

        await CreateMiddleware().InvokeAsync(context);

        await AssertRejectedAsync(context, "Missing required client certificate");
    }

    [Fact]
    public async Task BareBase64CertificateFromTheProxyIsAccepted()
    {
        var context = CreateContext(Cnf(Thumbprint(_cert)), Proxy);
        context.Request.Headers["X-Client-Cert"] = Convert.ToBase64String(_cert.RawData);

        await CreateMiddleware().InvokeAsync(context);

        _nextCalled.Should().BeTrue();
    }

    [Fact]
    public async Task CertificateLargerThanTheStackBufferIsStillBoundCorrectly()
    {
        using var large = CreateCertificate("CN=large-client", 6000);
        var header = Convert.ToBase64String(large.RawData);
        header.Length.Should().BeGreaterThan(6000);

        var matching = CreateContext(Cnf(Thumbprint(large)), Proxy);
        matching.Request.Headers["X-Client-Cert"] = header;
        await CreateMiddleware().InvokeAsync(matching);
        _nextCalled.Should().BeTrue();

        _nextCalled = false;
        var other = CreateContext(Cnf(Thumbprint(_cert)), Proxy);
        other.Request.Headers["X-Client-Cert"] = header;
        await CreateMiddleware().InvokeAsync(other);
        await AssertRejectedAsync(other, "Certificate thumbprint mismatch");
    }

    [Fact]
    public async Task CachedCertificateDoesNotAuthorizeATokenBoundToAnotherCertificate()
    {
        var header = Convert.ToBase64String(_cert.RawData);
        var first = CreateContext(Cnf(Thumbprint(_cert)), Proxy);
        first.Request.Headers["X-Client-Cert"] = header;
        await CreateMiddleware().InvokeAsync(first);
        _nextCalled.Should().BeTrue();

        _nextCalled = false;
        using var otherCert = CreateCertificate("CN=other-client");
        var second = CreateContext(Cnf(Thumbprint(otherCert)), Proxy);
        second.Request.Headers["X-Client-Cert"] = header;
        await CreateMiddleware().InvokeAsync(second);

        await AssertRejectedAsync(second, "Certificate thumbprint mismatch (cached)");
    }

    [Fact]
    public async Task ProxyCertificateThatFailsChainValidationIsRejectedAndNotCached()
    {
        var header = Convert.ToBase64String(_cert.RawData);
        var context = CreateContext(Cnf(Thumbprint(_cert)), Proxy);
        context.Request.Headers["X-Client-Cert"] = header;

        await CreateMiddleware(validateChain: true).InvokeAsync(context);

        await AssertRejectedAsync(context, "failed chain validation");

        // A second attempt must be validated again instead of being served from the cache.
        var retry = CreateContext(Cnf(Thumbprint(_cert)), Proxy);
        retry.Request.Headers["X-Client-Cert"] = header;
        await CreateMiddleware(validateChain: true).InvokeAsync(retry);
        await AssertRejectedAsync(retry, "failed chain validation");
    }

    [Fact]
    public async Task DirectCertificateThatDoesNotMatchTheTokenIsRejected()
    {
        using var otherCert = CreateCertificate("CN=other-client");
        var context = CreateContext(Cnf(Thumbprint(otherCert)), Outside);
        context.Connection.ClientCertificate = _cert;

        await CreateMiddleware(allowDirect: true).InvokeAsync(context);

        await AssertRejectedAsync(context, "Certificate thumbprint mismatch");
    }

    [Fact]
    public async Task DirectConnectionIsRejectedWhenDirectConnectionsAreDisabled()
    {
        var context = CreateContext(Cnf(Thumbprint(_cert)), Outside);
        context.Connection.ClientCertificate = _cert;

        await CreateMiddleware().InvokeAsync(context);

        await AssertRejectedAsync(context, "Missing required client certificate");
    }

    [Fact]
    public async Task OversizedThumbprintClaimNeverMatches()
    {
        var context = CreateContext(Cnf(new string('A', 200)), Outside);
        context.Connection.ClientCertificate = _cert;

        await CreateMiddleware(allowDirect: true).InvokeAsync(context);

        await AssertRejectedAsync(context, "Certificate thumbprint mismatch");
    }

    [Theory]
    [InlineData("{\"x5t#S256\":42}")]
    [InlineData("{\"x5t#S256\":\" \"}")]
    [InlineData("{\"kid\":\"abc\"}")]
    public async Task ConfirmationClaimWithoutUsableThumbprintIsRejected(string cnf)
    {
        var context = CreateContext(cnf, Outside);
        context.Connection.ClientCertificate = _cert;

        await CreateMiddleware(allowDirect: true).InvokeAsync(context);

        await AssertRejectedAsync(context, "Missing required certificate confirmation");
    }

    [Fact]
    public async Task CancellationWhileReadingTheClientCertificatePropagates()
    {
        var context = CreateContext(Cnf(Thumbprint(_cert)), Outside);
        context.Features.Set<ITlsConnectionFeature>(new CancelledTlsFeature());

        var act = () => CreateMiddleware(allowDirect: true).InvokeAsync(context);

        await act.Should().ThrowAsync<OperationCanceledException>();
        _nextCalled.Should().BeFalse();
    }

    private sealed class CancelledTlsFeature : ITlsConnectionFeature
    {
        public X509Certificate2? ClientCertificate { get; set; }

        public Task<X509Certificate2?> GetClientCertificateAsync(CancellationToken cancellationToken) =>
            Task.FromException<X509Certificate2?>(new OperationCanceledException());
    }
}
