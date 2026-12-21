using System.Collections.Concurrent;
using System.Text.Json;
using Sentinel.Application.DependencyInjection;
using Sentinel.AspNetCore.Endpoints;
using Sentinel.AspNetCore.Extensions;
using Sentinel.AspNetCore.Ssf;
using Sentinel.Redis.Extensions;
using Sentinel.Security.Abstractions.Options;
using Sentinel.Security.Abstractions.Security;
using Sentinel.Security.Abstractions.SSF;
using Sentinel.SSF;

namespace Sentinel.Interop.SsfReceiver;

/// <summary>
///     A host with Sentinel's push endpoint, signature validation, processor and Redis stores. Only the identity
///     provider behind the revocation port and the user directory are stand-ins.
/// </summary>
internal sealed class Receiver : IAsyncDisposable
{
    public const string Audience = "https://receiver.example/sentinel";
    public const string AuthToken = "conformance-run-only";
    public static readonly Uri Endpoint = new("https://localhost:5443/v1/ssf/events");
    private readonly WebApplication _app;

    private Receiver(WebApplication app) => _app = app;

    /// <summary>Gets the status codes answered to the transmitter, in order.</summary>
    public ConcurrentQueue<int> Answers { get; } = new();

    public UserDirectory Users => (UserDirectory)_app.Services.GetRequiredService<IAuthRevocationService>();

    public SsfVerificationState VerificationState => _app.Services.GetRequiredService<SsfVerificationState>();

    public static async Task<Receiver> StartAsync(string issuer)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls(Endpoint.GetLeftPart(UriPartial.Authority));
        builder.Services.Configure<SsfOptions>(o =>
        {
            o.Enabled = true;
            o.RequireAuthToken = true;
            o.AuthToken = AuthToken;
        });
        builder.Services
            .AddRedisSecurityCaches(o => o.EndPoint = Environment.GetEnvironmentVariable("REDIS") ?? "localhost:6379")
            .AddSingleton<UserDirectory>()
            .AddSingleton<IAuthRevocationService>(sp => sp.GetRequiredService<UserDirectory>())
            .AddSingleton<ISsfSubjectResolver>(sp => sp.GetRequiredService<UserDirectory>())
            .AddSsfProcessing(builder.Configuration)
            .Configure<SsfProcessingOptions>(o => o.TrustedSubjectIssuers.Add(Scenario.UserIssuer))
            .AddSsfStreamVerification()
            .AddSentinelSsfTokenValidation(new SsfTokenValidationOptions
            {
                Issuer = issuer,
                Audience = Audience,
                UseTransmitterMetadata = true,
                AllowRs256 = true // CAEP Interoperability Profile section 2.6
            })
            .AddSentinelHostBridges();

        var app = builder.Build();
        var receiver = new Receiver(app);
        app.Use(async (context, next) =>
        {
            await next(context);
            receiver.Answers.Enqueue(context.Response.StatusCode);
        });
        app.MapSentinelSsfReceiver();
        await app.StartAsync();
        return receiver;
    }

    /// <summary>Waits until at least this many SETs were answered and none arrived for the quiet period.</summary>
    public async Task WaitForSetsAsync(int minimum, int quietSeconds = 5)
    {
        var deadline = DateTime.UtcNow.AddSeconds(120);
        var quietSince = DateTime.UtcNow;
        var seen = Answers.Count;
        while (DateTime.UtcNow < deadline
               && (seen < minimum || DateTime.UtcNow - quietSince < TimeSpan.FromSeconds(quietSeconds)))
        {
            await Task.Delay(250);
            if (Answers.Count != seen)
            {
                seen = Answers.Count;
                quietSince = DateTime.UtcNow;
            }
        }
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}

/// <summary>Records revocations and knows one user by email address.</summary>
internal sealed class UserDirectory : IAuthRevocationService, ISsfSubjectResolver
{
    public ConcurrentBag<string> Revoked { get; } = [];

    public Task RevokeAllSessionsAsync(string subject, CancellationToken cancellationToken = default)
    {
        Revoked.Add(subject);
        return Task.CompletedTask;
    }

    public ValueTask<string?> ResolveAsync(JsonElement subjectId, SsfEventToken token,
        CancellationToken cancellationToken) =>
        ValueTask.FromResult(
            subjectId.TryGetProperty("email", out var email) && email.GetString() == Scenario.Email
                ? Scenario.EmailUser
                : null);
}
