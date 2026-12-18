using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Sentinel.Application.Common.Abstractions;
using Sentinel.Domain.Notifications;
using Sentinel.Infrastructure.Auth;

namespace Sentinel.Tests.Unit.Unit;

public sealed class EmailNotificationTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("https://accounts.example.com")]
    public async Task NotificationLinksEncodeTokenAsOneParameter(string? origin)
    {
        var queue = new Mock<INotificationService>();
        var messages = new List<NotificationMessage>();
        var ct = TestContext.Current.CancellationToken;
        queue.Setup(q => q.QueueNotificationAsync(It.IsAny<NotificationMessage>(), ct))
            .Callback<NotificationMessage, CancellationToken>((message, _) => messages.Add(message))
            .Returns(Task.CompletedTask);
        var options = new RegistrationOptions { VerificationBaseUrl = origin is null ? null : new Uri(origin) };
        var service = new LoggingEmailService(NullLogger<LoggingEmailService>.Instance, Microsoft.Extensions.Options.Options.Create(options), queue.Object);
        const string email = "person@example.com";
        const string token = "a&b=#";
        await service.SendVerificationEmailAsync(email, token, ct);
        await service.SendResetPasswordEmailAsync(email, token, ct);
        Assert.Collection(messages,
            verification =>
            {
                Assert.Equal("EmailVerification", verification.TemplateName);
                Assert.Contains($"{origin}/v1/users/verify-email?token=a%26b%3D%23", verification.TemplateData.ToString());
            },
            reset =>
            {
                Assert.Equal("PasswordReset", reset.TemplateName);
                Assert.Contains($"{origin}/reset-password?token=a%26b%3D%23", reset.TemplateData.ToString());
            });
    }
}
