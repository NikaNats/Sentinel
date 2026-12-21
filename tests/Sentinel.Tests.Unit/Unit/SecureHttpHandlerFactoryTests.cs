using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FluentAssertions;
using Sentinel.AspNetCore.Infrastructure;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>
///     The private root configured for outbound TLS may only excuse an untrusted chain. It must never excuse a
///     host name mismatch or a missing certificate.
/// </summary>
public sealed class SecureHttpHandlerFactoryTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory();
    private readonly X509Certificate2 _root;
    private readonly X509Certificate2 _leaf;
    private readonly X509Certificate2 _foreignLeaf;
    private readonly RemoteCertificateValidationCallback _callback;

    public SecureHttpHandlerFactoryTests()
    {
        _root = CreateRoot("CN=Sentinel Test Root");
        _leaf = CreateLeaf(_root, "CN=idp.internal");
        using var foreignRoot = CreateRoot("CN=Some Other Root");
        _foreignLeaf = CreateLeaf(foreignRoot, "CN=idp.internal");

        var rootPath = Path.Combine(_directory.FullName, "root.pem");
        File.WriteAllText(rootPath, _root.ExportCertificatePem());

        using var handler = SecureHttpHandlerFactory.Create(rootPath, isDevelopment: true);
        _callback = handler.SslOptions.RemoteCertificateValidationCallback!;
    }

    public void Dispose()
    {
        _root.Dispose();
        _leaf.Dispose();
        _foreignLeaf.Dispose();
        _directory.Delete(true);
    }

    [Fact]
    public void CertificateFromTheConfiguredRoot_WithOnlyChainErrors_IsAccepted() =>
        _callback(this, _leaf, null, SslPolicyErrors.RemoteCertificateChainErrors).Should().BeTrue();

    [Theory]
    [InlineData(SslPolicyErrors.RemoteCertificateNameMismatch)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch)]
    [InlineData(SslPolicyErrors.RemoteCertificateNotAvailable)]
    public void CertificateFromTheConfiguredRoot_WithAnyOtherError_IsRejected(SslPolicyErrors errors) =>
        _callback(this, _leaf, null, errors).Should().BeFalse();

    [Fact]
    public void CertificateFromAnotherRoot_IsRejected() =>
        _callback(this, _foreignLeaf, null, SslPolicyErrors.RemoteCertificateChainErrors).Should().BeFalse();

    [Fact]
    public void MissingCertificate_IsRejected() =>
        _callback(this, null, null, SslPolicyErrors.RemoteCertificateChainErrors).Should().BeFalse();

    [Fact]
    public void NoErrors_IsAccepted() =>
        _callback(this, _foreignLeaf, null, SslPolicyErrors.None).Should().BeTrue();

    private static X509Certificate2 CreateRoot(string subject)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static X509Certificate2 CreateLeaf(X509Certificate2 issuer, string subject)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        return request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7),
            RandomNumberGenerator.GetBytes(16));
    }
}
