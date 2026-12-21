using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.Extensions.Options;
using Sentinel.Infrastructure.Cryptography;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>Key-ring hot reload and malformed-input handling of the envelope encryption service.</summary>
public sealed class AesGcmEncryptionServiceReloadTests
{
    private static string NewKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static string KeyIdOf(byte[] envelope) => System.Text.Encoding.UTF8.GetString(envelope, 2, envelope[1]);

    private static CryptographyOptions Ring(string activeKeyId, params (string Id, string Key)[] keys) =>
        new() { ActiveKeyId = activeKeyId, KeyRing = keys.ToDictionary(k => k.Id, k => k.Key) };

    [Fact]
    public void ReloadedKeyRingIsUsedForNewCiphertextsAndStillDecryptsOldOnes()
    {
        var keyA = NewKey();
        var monitor = new ReloadableMonitor(Ring("key-a", ("key-a", keyA)));
        using var sut = new AesGcmEncryptionService(monitor);
        var before = sut.Encrypt("secret");

        monitor.Reload(Ring("key-b", ("key-a", keyA), ("key-b", NewKey())));
        var after = sut.Encrypt("secret");

        KeyIdOf(before).Should().Be("key-a");
        KeyIdOf(after).Should().Be("key-b");
        sut.Decrypt(before).Should().Be("secret");
        sut.Decrypt(after).Should().Be("secret");
    }

    [Fact]
    public void InvalidReloadKeepsTheLastGoodKeyRingInsteadOfBreakingEncryption()
    {
        var monitor = new ReloadableMonitor(Ring("key-a", ("key-a", NewKey())));
        using var sut = new AesGcmEncryptionService(monitor);
        var before = sut.Encrypt("secret");

        monitor.Reload(Ring("key-missing", ("key-b", "not-base64!")));

        sut.Decrypt(before).Should().Be("secret");
        KeyIdOf(sut.Encrypt("still works")).Should().Be("key-a");
    }

    [Fact]
    public void DisposedServiceStopsListeningForReloads()
    {
        var monitor = new ReloadableMonitor(Ring("key-a", ("key-a", NewKey())));
        var sut = new AesGcmEncryptionService(monitor);

        sut.Dispose();

        monitor.ListenerCount.Should().Be(0);
    }

    [Fact]
    public void KeyIdThatDoesNotFitTheEnvelopeHeaderIsRejectedAtEncryption()
    {
        var longId = new string('k', 256);
        AesGcmEncryptionService Create() => new(new ReloadableMonitor(Ring(longId, (longId, NewKey()))));

        var act = () =>
        {
            using var sut = Create();
            return sut.Encrypt("secret");
        };

        act.Should().Throw<Exception>();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(29)]
    public void TruncatedCiphertextIsRejected(int length)
    {
        using var sut = new AesGcmEncryptionService(new ReloadableMonitor(Ring("key-a", ("key-a", NewKey()))));
        var truncated = new byte[length];

        var decrypt = () => sut.Decrypt(truncated);
        var envelope = () => sut.DecryptEnvelope(truncated);

        decrypt.Should().Throw<CryptographicException>().WithMessage("*too short*");
        envelope.Should().Throw<CryptographicException>().WithMessage("*too short*");
    }

    private sealed class ReloadableMonitor(CryptographyOptions initial) : IOptionsMonitor<CryptographyOptions>
    {
        private readonly List<Action<CryptographyOptions, string?>> _listeners = [];

        public int ListenerCount => _listeners.Count;
        public CryptographyOptions CurrentValue { get; private set; } = initial;

        public CryptographyOptions Get(string? name) => CurrentValue;

        public IDisposable OnChange(Action<CryptographyOptions, string?> listener)
        {
            _listeners.Add(listener);
            return new Subscription(() => _listeners.Remove(listener));
        }

        public void Reload(CryptographyOptions next)
        {
            CurrentValue = next;
            foreach (var listener in _listeners.ToArray())
            {
                listener(next, null);
            }
        }

        private sealed class Subscription(Action dispose) : IDisposable
        {
            public void Dispose() => dispose();
        }
    }
}
