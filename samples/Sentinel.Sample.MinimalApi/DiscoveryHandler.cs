namespace Sentinel.Sample.MinimalApi;

/// <summary>
/// Track a transport outage before the first successful metadata fetch. IdentityModel can
/// translate this into a signing-key miss, losing the original transport exception.
/// A refresh failure after startup cannot invalidate working cached keys.
/// </summary>
internal sealed class DiscoveryHandler(HttpMessageHandler inner, TimeSpan? budget = null) : DelegatingHandler(inner)
{
    private const int Failed = -1;
    private const int Available = 1;
    private int _state;

    public bool ColdStartUnavailable => Volatile.Read(ref _state) == Failed;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        using var deadline = budget.HasValue ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken) : null;
        deadline?.CancelAfter(budget.GetValueOrDefault());
        try
        {
            var response = await base.SendAsync(request, deadline?.Token ?? cancellationToken);
            if (response.IsSuccessStatusCode)
                Interlocked.Exchange(ref _state, Available);
            return response;
        }
        catch (OperationCanceledException ex) when (deadline?.IsCancellationRequested == true && !cancellationToken.IsCancellationRequested)
        {
            Interlocked.CompareExchange(ref _state, Failed, 0);
            throw new HttpRequestException("Discovery exceeded the configured timeout.", ex);
        }
        catch (HttpRequestException)
        {
            Interlocked.CompareExchange(ref _state, Failed, 0);
            throw;
        }
    }
}
