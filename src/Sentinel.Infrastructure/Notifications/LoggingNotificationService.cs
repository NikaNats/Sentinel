using Sentinel.Application.Common.Abstractions;
using Sentinel.Domain.Notifications;

namespace Sentinel.Infrastructure.Notifications;

internal sealed class LoggingNotificationService(ILogger<LoggingNotificationService> logger) : INotificationService
{
    public Task QueueNotificationAsync(NotificationMessage message, CancellationToken ct)
    {
        _ = ct;
        logger.LogInformation("NOTIFICATION QUEUED: {Type} to {Recipient} - {Subject}",
            message.Type, Mask(message.To.Identifier), message.Subject);
        return Task.CompletedTask;
    }

    // Never write a full address to logs: keep the first character and the domain for diagnostics.
    private static string Mask(string identifier)
    {
        var at = identifier.IndexOf('@', StringComparison.Ordinal);
        return at > 0 ? identifier[..1] + "***" + identifier[at..] : "***";
    }
}
