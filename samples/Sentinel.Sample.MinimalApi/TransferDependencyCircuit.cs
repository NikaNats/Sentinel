using Sentinel.Security.Abstractions.Exceptions;

namespace Sentinel.Sample.MinimalApi;

/// <summary>Reject transfers during confirmed dependency outages. Only the normal pipeline can authorize one.</summary>
internal sealed class TransferDependencyCircuit(TimeProvider clock)
{
    private sealed record Outage(long Started, int Status);
    private sealed class DiscoveryFailure;

    private Outage? _outage;
    private int _probing;

    internal static void RecordFailure(HttpContext context, Exception? error)
    {
        for (; error != null; error = error.InnerException)
        {
            if (error is SecurityInfrastructureException failure)
            {
                context.Features.Set(failure);
                return;
            }

            if (error is HttpRequestException)
            {
                context.Features.Set(new DiscoveryFailure());
                return;
            }
        }
    }

    public async Task InvokeAsync(HttpContext context, RequestDelegate next)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<IEndpointNameMetadata>()?.EndpointName != "ExecuteTransfer")
        {
            await next(context);
            return;
        }

        var outage = Volatile.Read(ref _outage);
        if (outage != null && (clock.GetElapsedTime(outage.Started) < TimeSpan.FromSeconds(3) ||
                               Interlocked.CompareExchange(ref _probing, 1, 0) != 0))
        {
            context.Response.StatusCode = outage.Status;
            if (outage.Status == StatusCodes.Status401Unauthorized)
                context.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
            else
                context.Response.Headers.RetryAfter = "3";
            return;
        }

        try
        {
            await next(context);
            var status = context.Response.StatusCode;
            if (status is 401 or 503 && (context.Features.Get<SecurityInfrastructureException>() != null ||
                                         context.Features.Get<DiscoveryFailure>() != null))
            {
                Volatile.Write(ref _outage, new Outage(clock.GetTimestamp(), status));
            }
            else if (outage != null && (status is >= 200 and < 300 ||
                                        (!context.Response.Headers.ContainsKey("DPoP-Nonce") &&
                                         clock.GetElapsedTime(outage.Started) >= TimeSpan.FromSeconds(10))))
            {
                // A nonce challenge alone cannot establish recovery. Limit probes until a transfer
                // succeeds, with a bounded fallback for idle clients and unsuccessful handshakes.
                Interlocked.CompareExchange(ref _outage, null, outage);
            }
        }
        finally
        {
            if (outage != null)
                Volatile.Write(ref _probing, 0);
        }
    }
}
