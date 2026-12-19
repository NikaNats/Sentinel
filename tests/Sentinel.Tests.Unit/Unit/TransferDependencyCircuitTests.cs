using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.Tokens;
using Sentinel.Sample.MinimalApi;
using Sentinel.Security.Abstractions.Exceptions;

namespace Sentinel.Tests.Unit.Unit;

public sealed class TransferDependencyCircuitTests
{
    private static DefaultHttpContext Transfer()
    {
        var context = new DefaultHttpContext();
        context.SetEndpoint(new Endpoint(null,
            new EndpointMetadataCollection(new EndpointNameMetadata("ExecuteTransfer")), "Transfer"));
        return context;
    }

    private sealed class MetadataTransport : HttpMessageHandler
    {
        public bool Online { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Online ? Task.FromResult(new HttpResponseMessage()) : throw new HttpRequestException();
    }

    [Fact]
    public async Task Discovery_OnlyColdTransportFailureCanOpenCircuit()
    {
        var transport = new MetadataTransport();
        var handler = new DiscoveryHandler(transport);
        using var client = new HttpClient(handler);
        const string url = "https://issuer.invalid/.well-known/openid-configuration";
        Assert.False(handler.ColdStartUnavailable);
        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(url, TestContext.Current.CancellationToken));
        Assert.True(handler.ColdStartUnavailable);
        transport.Online = true;
        using var response = await client.GetAsync(url, TestContext.Current.CancellationToken);
        Assert.False(handler.ColdStartUnavailable);
        transport.Online = false;
        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(url, TestContext.Current.CancellationToken));
        Assert.False(handler.ColdStartUnavailable);
    }

    [Theory]
    [InlineData(401)]
    [InlineData(503)]
    public async Task Outage_RejectsOnlyTransfers_AndAdmitsOneRecoveryProbe(int status)
    {
        var time = new FakeTimeProvider();
        var circuit = new TransferDependencyCircuit(time);
        await circuit.InvokeAsync(Transfer(), context =>
        {
            if (status == 401)
                TransferDependencyCircuit.RecordFailure(context, new SecurityTokenSignatureKeyNotFoundException(), true);
            else
                context.Features.Set<SecurityInfrastructureException>(new SessionBlacklistUnavailableException("down"));
            context.Response.StatusCode = status;
            return Task.CompletedTask;
        });

        var rejected = Transfer();
        await circuit.InvokeAsync(rejected, _ => throw new InvalidOperationException());
        Assert.Equal(status, rejected.Response.StatusCode);
        var health = new DefaultHttpContext();
        await circuit.InvokeAsync(health, _ => Task.CompletedTask);
        Assert.Equal(200, health.Response.StatusCode);

        time.Advance(TimeSpan.FromSeconds(3));
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var probe = circuit.InvokeAsync(Transfer(), _ => gate.Task);
        var concurrent = Transfer();
        await circuit.InvokeAsync(concurrent, _ => throw new InvalidOperationException());
        Assert.Equal(status, concurrent.Response.StatusCode);
        gate.SetResult();
        await probe;
        var recovered = Transfer();
        await circuit.InvokeAsync(recovered, _ => Task.CompletedTask);
        Assert.Equal(200, recovered.Response.StatusCode);
    }

    [Fact]
    public async Task NonceChallenge_DoesNotProveRecovery()
    {
        var time = new FakeTimeProvider();
        var circuit = new TransferDependencyCircuit(time);
        await circuit.InvokeAsync(Transfer(), context =>
        {
            TransferDependencyCircuit.RecordFailure(context,
                new InvalidOperationException("authentication failed", new SessionBlacklistUnavailableException("down")));
            context.Response.StatusCode = 503;
            return Task.CompletedTask;
        });
        time.Advance(TimeSpan.FromSeconds(12));
        await circuit.InvokeAsync(Transfer(), context =>
        {
            context.Response.Headers["DPoP-Nonce"] = "challenge";
            context.Response.StatusCode = 401;
            return Task.CompletedTask;
        });
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var retry = circuit.InvokeAsync(Transfer(), _ => gate.Task);
        var concurrent = Transfer();
        await circuit.InvokeAsync(concurrent, _ => Task.CompletedTask);
        gate.SetResult();
        await retry;
        Assert.Equal(503, concurrent.Response.StatusCode);
    }

    [Fact]
    public async Task InvalidToken_DoesNotBlockOtherUsers()
    {
        var circuit = new TransferDependencyCircuit(new FakeTimeProvider());
        await circuit.InvokeAsync(Transfer(), context =>
        {
            TransferDependencyCircuit.RecordFailure(context, new SecurityTokenSignatureKeyNotFoundException());
            context.Response.StatusCode = 401;
            return Task.CompletedTask;
        });
        var next = Transfer();
        await circuit.InvokeAsync(next, _ => Task.CompletedTask);
        Assert.Equal(200, next.Response.StatusCode);
    }

    private sealed class PendingDiscovery : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException();
        }
    }

    [Fact]
    public async Task ColdMetadataDeadlineIsDistinctFromCallerCancellation()
    {
        var handler = new DiscoveryHandler(new PendingDiscovery(), TimeSpan.FromMilliseconds(50));
        using var client = new HttpClient(handler);
        const string url = "https://issuer.invalid/.well-known/openid-configuration";
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetAsync(url, new CancellationToken(true)));
        Assert.False(handler.ColdStartUnavailable);
        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(url, TestContext.Current.CancellationToken));
        Assert.True(handler.ColdStartUnavailable);
    }
}
