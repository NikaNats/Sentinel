using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;
using Sentinel.Security.Diagnostics;

namespace Sentinel.AspNetCore.Infrastructure;

/// <summary>
///     Options for Kestrel certificate hot reload.
/// </summary>
public sealed class KestrelCertificateReloaderOptions
{
    public const string SectionName = "Kestrel:CertificateReloader";

    /// <summary>
    ///     Path to the certificate file (PEM with private key, or PFX).
    ///     Supports both PEM (certificate + private key in one file) and PFX formats.
    /// </summary>
    public string? Path { get; set; }
    public string? KeyPath { get; set; }

    /// <summary>
    ///     Password for PFX certificate (not needed for PEM).
    /// </summary>
    public string? Password { get; set; }

    /// <summary>
    ///     Debounce interval for file system changes.
    ///     Default: 500ms to avoid reacting to partial writes.
    /// </summary>
    public TimeSpan DebounceInterval { get; set; } = TimeSpan.FromMilliseconds(500);

    /// <summary>
    ///     Minimum days remaining before a certificate is considered near expiry.
    ///     Used for alerting via metrics.
    /// </summary>
    public int WarningDaysThreshold { get; set; } = 30;

    /// <summary>
    ///     Maximum time to wait for initial certificate load on startup.
    /// </summary>
    public TimeSpan StartupTimeout { get; set; } = TimeSpan.FromSeconds(30);
}

/// <summary>
///     Hot-reloadable certificate provider for Kestrel.
///     Watches a certificate file and atomically swaps the certificate
///     used by Kestrel's ServerCertificateSelector without restart.
/// </summary>
public sealed class KestrelCertificateReloader : IDisposable
{
    private KestrelCertificateReloaderOptions _options;
    private readonly IDisposable? _subscription;
    private bool _disposed;
    private readonly FileSystemWatcher _watcher;
    private CancellationTokenSource _debounceCts = new();
    private readonly object _swapLock = new();

    private volatile X509Certificate2? _currentCert;
    private double _daysRemaining;

    /// <summary>
    ///     Gets the currently active certificate, or null if not yet loaded.
    /// </summary>
    public X509Certificate2? CurrentCertificate => _currentCert;

    /// <summary>
    ///     Gets the days remaining until the current certificate expires.
    /// </summary>
    public double DaysRemaining => Interlocked.CompareExchange(ref _daysRemaining, 0, 0);

    /// <summary>
    ///     Event raised when the certificate is successfully reloaded.
    /// </summary>
    public event EventHandler<CertificateReloadedEventArgs>? CertificateReloaded;

    public KestrelCertificateReloader(IOptionsMonitor<KestrelCertificateReloaderOptions> optionsMonitor)
    {
        _options = optionsMonitor.CurrentValue;

        using var startup = new CancellationTokenSource(_options.StartupTimeout);
        var initial = LoadCertificateFromFileAsync(_options, startup.Token).GetAwaiter().GetResult()
            ?? throw new InvalidOperationException("Initial TLS certificate is missing.");

        // Watch the whole directory, not just the file name: Kubernetes secret/cert-manager mounts rotate
        // by atomically re-pointing a "..data" symlink (a rename), which never touches the file name itself.
        // Events are debounced, so sibling writes (e.g. the key file) collapse into one reload.
        _watcher = new FileSystemWatcher
        {
            Path = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(_options.Path!))!,
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime
                           | NotifyFilters.FileName | NotifyFilters.DirectoryName
        };
        _watcher.Changed += OnFileChanged;
        _watcher.Created += OnFileChanged;
        _watcher.Renamed += OnFileChanged;

        SwapCertificate(initial);
        _watcher.EnableRaisingEvents = true;
        _subscription = optionsMonitor.OnChange(opts => ScheduleReload(opts));
    }

    private void OnFileChanged(object sender, FileSystemEventArgs e) => ScheduleReload(null);

    private void ScheduleReload(KestrelCertificateReloaderOptions? options)
    {
        lock (_swapLock)
        {
            if (_disposed) return;
            if (options != null)
            {
                if (string.IsNullOrWhiteSpace(options.Path)) return;
                var directory = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(options.Path));
                if (!Directory.Exists(directory)) return;
                _watcher.Path = directory;
                _options = options;
            }

            _debounceCts.Cancel();
            _debounceCts.Dispose();
            _debounceCts = new CancellationTokenSource();
            _ = ReloadAsync(_options, _debounceCts.Token);
        }
    }

    private async Task ReloadAsync(KestrelCertificateReloaderOptions options, CancellationToken token)
    {
        try
        {
            await Task.Delay(options.DebounceInterval, token).ConfigureAwait(false);
            var cert = await LoadCertificateFromFileAsync(options, token).ConfigureAwait(false);
            if (cert == null) return;
            lock (_swapLock)
            {
                if (_disposed || token.IsCancellationRequested) cert.Dispose();
                else SwapCertificate(cert);
            }
        }
#pragma warning disable CA1031
        catch (Exception)
        {
            // Log error but keep serving old certificate
        }
#pragma warning restore CA1031
    }

    private static async Task<X509Certificate2?> LoadCertificateFromFileAsync(
        KestrelCertificateReloaderOptions options,
        CancellationToken ct)
    {
        var path = options.Path;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return null;
        }

        const int maxRetries = 3;
        const int baseDelayMs = 100;

        for (int attempt = 0; attempt < maxRetries; attempt++)
        {
            try
            {
                X509Certificate2 cert;
                if (path.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase) ||
                    path.EndsWith(".p12", StringComparison.OrdinalIgnoreCase))
                {
                    var bytes = await File.ReadAllBytesAsync(path, ct).ConfigureAwait(false);
                    cert = X509CertificateLoader.LoadPkcs12(bytes, options.Password,
                        OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
                }
                else
                {
                    cert = X509Certificate2.CreateFromPemFile(path, options.KeyPath);
                    if (OperatingSystem.IsWindows())
                    {
                        // Schannel requires a key container for server handshakes.
                        using var pem = cert;
                        var pfx = pem.Export(X509ContentType.Pfx);
                        try { cert = X509CertificateLoader.LoadPkcs12(pfx, null); }
                        finally { CryptographicOperations.ZeroMemory(pfx); }
                    }
                }

                var now = DateTime.UtcNow;
                if (!cert.HasPrivateKey || cert.NotBefore.ToUniversalTime() > now || cert.NotAfter.ToUniversalTime() <= now)
                {
                    cert.Dispose();
                    throw new InvalidOperationException("TLS certificate needs a private key and a current validity period.");
                }

                return cert;
            }
#pragma warning disable CA1031
            catch (CryptographicException) when (attempt < maxRetries - 1)
            {
                await Task.Delay(baseDelayMs * (attempt + 1), ct).ConfigureAwait(false);
            }
            catch (IOException) when (attempt < maxRetries - 1)
            {
                await Task.Delay(baseDelayMs * (attempt + 1), ct).ConfigureAwait(false);
            }
#pragma warning restore CA1031
        }

        return null;
    }

    private void SwapCertificate(X509Certificate2 newCert)
    {
        lock (_swapLock)
        {
            var oldCert = Interlocked.Exchange(ref _currentCert, newCert);

            if (oldCert != null)
            {
                _ = Task.Run(async () =>
                {
                    await Task.Delay(TimeSpan.FromSeconds(5), CancellationToken.None);
                    oldCert.Dispose();
                });
            }

            var daysRemaining = (newCert.NotAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays;
            _daysRemaining = daysRemaining;
            AuthTelemetry.TlsCertDaysRemaining = Interlocked.Exchange(ref _daysRemaining, daysRemaining);

            CertificateReloaded?.Invoke(this, new CertificateReloadedEventArgs(newCert));
        }
    }

    public void Dispose()
    {
        lock (_swapLock)
        {
            if (_disposed) return;
            _disposed = true;
        }
        _subscription?.Dispose();
        _watcher.EnableRaisingEvents = false;
        _watcher.Dispose();
        _debounceCts.Cancel();
        _debounceCts.Dispose();

        var cert = Interlocked.Exchange(ref _currentCert, null);
        cert?.Dispose();
    }
}

/// <summary>
///     Event arguments for certificate reload events.
/// </summary>
public sealed class CertificateReloadedEventArgs : EventArgs
{
    public CertificateReloadedEventArgs(X509Certificate2 certificate)
    {
        Certificate = certificate;
    }

    public X509Certificate2 Certificate { get; }
}