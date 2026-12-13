using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Sentinel.AspNetCore.Infrastructure;

namespace Sentinel.Tests.Unit.Unit;

public sealed class TlsRotationTests
{
    [Fact]
    public async Task NewHandshakesUseRotatedCertificate()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(directory.FullName, "server.pfx");
            var first = Replace(path);
            var builder = WebApplication.CreateBuilder();
            builder.Configuration["Kestrel:CertificateReloader:Path"] = path;
            builder.Services.AddKestrelCertificateReloader(builder.Configuration);
            builder.WebHost.UseKestrelCertificateReloader();
            builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps()));
            await using var app = builder.Build();
            var ct = TestContext.Current.CancellationToken;
            await app.StartAsync(ct);
            var port = new Uri(app.Urls.Single()).Port;
            await VerifyAsync(port, first, ct);
            var rotated = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            app.Services.GetRequiredService<KestrelCertificateReloader>().CertificateReloaded +=
                (_, args) => { if (args.Certificate.Thumbprint != first) rotated.TrySetResult(); };
            var second = Replace(path);
            await rotated.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            await VerifyAsync(port, second, ct);
        }
        finally
        {
            directory.Delete(true);
        }
    }

    private static string Replace(string path)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        File.WriteAllBytes(path + ".tmp", cert.Export(X509ContentType.Pfx));
        File.Move(path + ".tmp", path, true);
        return cert.Thumbprint;
    }

    private static async Task VerifyAsync(int port, string expected, CancellationToken ct)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, ct);
        await using var stream = new SslStream(client.GetStream(), false,
            (_, certificate, _, _) => certificate?.GetCertHashString() == expected);
        await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost", AllowTlsResume = false
        }, ct);
    }
}
