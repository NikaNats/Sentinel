using Microsoft.Extensions.DependencyInjection;
using Sentinel.Contracts.Shared;
using Sentinel.Security.Abstractions.Session;

namespace Sentinel.Contracts.Redis;

/// <summary>
///     CONTRACT: per-subject "tokens issued before" record (sub-only back-channel logout) against real Redis.
/// </summary>
[Collection(RedisContractCollection.Name)]
[ContractVersion("CONTRACT-001", "1.0", Target = "Redis 7.4 (StackExchange.Redis)")]
public sealed class SubjectRevocationContractTests(RedisContractFixture fixture)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private ISubjectRevocationStore Store => fixture.ProviderA.GetRequiredService<ISubjectRevocationStore>();

    private static DateTimeOffset Ms(DateTimeOffset value) =>
        DateTimeOffset.FromUnixTimeMilliseconds(value.ToUnixTimeMilliseconds());

    [Fact(DisplayName = "CONTRACT: unknown subject has no revocation")]
    public async Task UnknownSubject_ReturnsNull() =>
        (await Store.GetTokensRevokedBeforeAsync($"user-{Guid.NewGuid():N}", Ct)).Should().BeNull();

    [Fact(DisplayName = "CONTRACT: the instant only moves forward and the retention is never shortened")]
    public async Task Revocation_KeepsMaximumInstantAndRetention()
    {
        var subject = $"user-{Guid.NewGuid():N}";
        var now = DateTimeOffset.UtcNow;

        await Store.RevokeTokensIssuedBeforeAsync(subject, now, now.AddMinutes(10), Ct);
        await Store.RevokeTokensIssuedBeforeAsync(subject, now.AddMinutes(-5), now.AddSeconds(5), Ct);
        (await Store.GetTokensRevokedBeforeAsync(subject, Ct)).Should().Be(Ms(now));

        await Store.RevokeTokensIssuedBeforeAsync(subject, now.AddSeconds(30), now.AddMinutes(10), Ct);
        (await Store.GetTokensRevokedBeforeAsync(subject, Ct)).Should().Be(Ms(now.AddSeconds(30)));

        var key = "sentinel-contract-a:subject-revoked:" + Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(subject)));
        var ttl = await fixture.RawDatabase.KeyTimeToLiveAsync(key);
        ttl.Should().BeGreaterThan(TimeSpan.FromMinutes(9));
    }

    [Fact(DisplayName = "CONTRACT: the record expires with its retention")]
    public async Task Revocation_ExpiresAfterRetention()
    {
        var subject = $"user-{Guid.NewGuid():N}";
        var now = DateTimeOffset.UtcNow;

        await Store.RevokeTokensIssuedBeforeAsync(subject, now, now.AddSeconds(1), Ct);
        await Task.Delay(1600, Ct);

        (await Store.GetTokensRevokedBeforeAsync(subject, Ct)).Should().BeNull();
    }

    [Fact(DisplayName = "CONTRACT: subject revocations are isolated by key prefix")]
    public async Task Revocation_IsIsolatedByPrefix()
    {
        var subject = $"user-{Guid.NewGuid():N}";
        await Store.RevokeTokensIssuedBeforeAsync(subject, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(1), Ct);

        (await fixture.ProviderB.GetRequiredService<ISubjectRevocationStore>()
            .GetTokensRevokedBeforeAsync(subject, Ct)).Should().BeNull();
    }
}
