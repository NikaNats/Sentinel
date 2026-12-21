using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Sentinel.Application.DependencyInjection;
using Sentinel.AspNetCore.Extensions;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Abstractions.Replay;
using Sentinel.Security.Abstractions.Security;
using Sentinel.Security.Abstractions.Session;
using Sentinel.Security.Abstractions.SSF;
using Sentinel.SSF;
using ISsfEventProcessor = Sentinel.Application.Auth.Interfaces.ISsfEventProcessor;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>The SSF services as a host registers them: container, handlers and the bridge to the endpoint.</summary>
public sealed class SsfPipelineTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task VerificationStateIsCheckedAndItsErrorCodeReachesTheEndpoint(bool genuine)
    {
        await using var provider = CreateProvider("token");
        await using var scope = provider.CreateAsyncScope();
        var state = genuine ? scope.ServiceProvider.GetRequiredService<SsfVerificationState>().Create("s") : "forged";

        var result = await scope.ServiceProvider.GetRequiredService<ISsfEventProcessor>()
            .ProcessAsync(state, TestContext.Current.CancellationToken);

        result.IsSuccess.Should().Be(genuine);
        result.ErrorCode.Should().Be(genuine ? null : "invalid_state");
    }

    [Fact]
    public async Task VerificationNeedsTheAuthToken()
    {
        await using var provider = CreateProvider(null);

        var act = provider.GetRequiredService<SsfVerificationState>;

        act.Should().Throw<InvalidOperationException>().WithMessage("Stream verification needs Ssf:AuthToken.");
    }

    private static ServiceProvider CreateProvider(string? authToken)
    {
        var replay = new Mock<IJtiReplayCache>();
        replay.Setup(r => r.TryMarkUsedAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        var services = new ServiceCollection()
            .AddLogging()
            .AddSingleton(replay.Object)
            .AddSingleton(Mock.Of<ISessionBlacklistCache>())
            .AddSingleton(Mock.Of<IAuthRevocationService>())
            .AddSingleton<ISsfTokenValidator, StateValidator>()
            .AddSsfProcessing(new ConfigurationBuilder().Build())
            .AddSsfStreamVerification()
            .AddSentinelHostBridges();
        services.Configure<SsfOptions>(o => o.AuthToken = authToken);
        return services.BuildServiceProvider(validateScopes: true);
    }

    // The "SET" is the state itself, so the test covers the wiring and not the signature.
    private sealed class StateValidator : ISsfTokenValidator
    {
        public Task<SsfValidationResult> ValidateAsync(string setToken, CancellationToken cancellationToken = default) =>
            Task.FromResult(SsfValidationResult.Success(new SsfEventToken("https://tx.example",
                DateTimeOffset.UtcNow.ToUnixTimeSeconds(), "jti", "api", null,
                new Dictionary<string, JsonElement>
                {
                    [SsfVerificationEventHandler.VerificationEventType] =
                        JsonElement.Parse($$"""{"state":"{{setToken}}"}""")
                })
            {
                SubjectId = JsonElement.Parse("""{"format":"opaque","id":"s"}""")
            }));
    }
}
