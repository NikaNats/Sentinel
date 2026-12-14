using System.Security.Cryptography;
using Sentinel.Security.Diagnostics;

namespace Sentinel.Sample.MinimalApi;

internal sealed class SampleSecrets : IPrivacyKeyManager
{
    private readonly byte[] _pepper;

    private SampleSecrets(byte[] pepper) => _pepper = pepper;

    public ReadOnlySpan<byte> GetMasterPepper() => _pepper;

    public static SampleSecrets Create(WebApplicationBuilder builder)
    {
        var config = builder.Configuration;
        const string pepperKey = "Sentinel:PrivacyPepper";
        const string captchaKey = "Sentinel:Security:Captcha:SecretKey";
        if (builder.Environment.IsDevelopment())
        {
            config[pepperKey] ??= RandomSecret();
            config[captchaKey] ??= RandomSecret();
            if (!config.GetSection("Cryptography:KeyRing").Exists())
                config["Cryptography:KeyRing:default"] = RandomSecret();
            config["Sentinel:Redis:EndPoint"] ??= "localhost:6379";
        }

        if (!config.GetSection("Cryptography:KeyRing").Exists())
            throw new InvalidOperationException("Configure Cryptography:KeyRing before startup.");
        if (config.GetValue<bool>("Sentinel:Security:Captcha:Enabled") && string.IsNullOrWhiteSpace(config[captchaKey]))
            throw new InvalidOperationException("Set Sentinel:Security:Captcha:SecretKey when CAPTCHA is enabled.");

        var pepper = new byte[32];
        if (!Convert.TryFromBase64String(config[pepperKey] ?? "", pepper, out var length) ||
            length != pepper.Length || pepper.All(b => b == 0))
            throw new InvalidOperationException("Set Sentinel:PrivacyPepper to 32 random bytes in Base64.");

        foreach (var key in config.GetSection("Cryptography:KeyRing").GetChildren())
        {
            var bytes = Convert.FromBase64String(key.Value ?? "");
            if (bytes.Length != 32 || bytes.All(b => b == 0) || CryptographicOperations.FixedTimeEquals(bytes, pepper))
                throw new InvalidOperationException("Provide independent random 32-byte keys in Cryptography:KeyRing.");
        }

        return new SampleSecrets(pepper);
    }

    private static string RandomSecret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
}
