using System.Net;
using System.Net.Http.Headers;

namespace Sentinel.Keycloak.Handlers;

/// <summary>
///     Injects Keycloak admin bearer tokens into outgoing admin API requests.
/// </summary>
internal sealed class KeycloakAdminAuthHandler(KeycloakAdminTokenProvider tokenProvider) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var token = await tokenProvider.GetAccessTokenAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(token))
        {
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            {
                RequestMessage = request,
                ReasonPhrase = "Identity Provider Admin Token Unavailable"
            };
        }

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var response = await base.SendAsync(request, cancellationToken);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return response;
        }

        // The cached admin token was revoked or rotated before its expiry. Drop it and retry once with a
        // fresh token; otherwise every admin call fails until the old token expires.
        tokenProvider.Invalidate(token);
        var freshToken = await tokenProvider.GetAccessTokenAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(freshToken) || string.Equals(freshToken, token, StringComparison.Ordinal)
            || (request.Content is { } content && !IsReplayable(content)))
        {
            return response;
        }

        response.Dispose();
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", freshToken);
        return await base.SendAsync(request, cancellationToken);
    }

    // Buffered content (JSON, form, string, bytes) can be sent again; a one-shot stream cannot.
    private static bool IsReplayable(HttpContent content) => content is not StreamContent;
}
