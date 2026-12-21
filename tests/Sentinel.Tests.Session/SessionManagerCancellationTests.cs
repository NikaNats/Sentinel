using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Sentinel.Tests.Session;

public sealed class SessionManagerCancellationTests
{
    [Fact]
    public async Task IsSessionRevokedAsync_WhenTheCallerCancels_PropagatesInsteadOfReportingAStoreFailure()
    {
        var manager = new SessionManager(new CancellingBlacklist(), Options.Create(new SessionManagementOptions()),
            NullLogger<SessionManager>.Instance);

        var act = () => manager.IsSessionRevokedAsync("sid-1", new CancellationToken(true));

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    private sealed class CancellingBlacklist : ISessionBlacklistCache
    {
        public Task BlacklistSessionAsync(string sessionId, DateTimeOffset expiresAt,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<bool> IsBlacklistedAsync(string sessionId, CancellationToken cancellationToken = default) =>
            Task.FromCanceled<bool>(cancellationToken);

        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
