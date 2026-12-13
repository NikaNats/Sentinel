// Sentinel Security API - FAPI 2.0 Compliant

namespace Sentinel.Keycloak.Dpop;

/// <summary>
///     Signs outbound token requests with the client key unless the
///     calling service has already signed the request.
/// </summary>
public sealed class DpopProofDelegatingHandler(KeycloakDpopProofFactory proofFactory) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        if (!request.Headers.Contains("DPoP"))
        {
            request.Headers.Add("DPoP",
                proofFactory.CreateProof(request.Method.Method, request.RequestUri!.AbsoluteUri));
        }

        return await base.SendAsync(request, cancellationToken);
    }
}