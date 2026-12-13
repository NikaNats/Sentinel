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
        if (request.Headers.Contains("DPoP")) return await base.SendAsync(request, cancellationToken);

        var uri = request.RequestUri!;
        var target = uri.GetLeftPart(UriPartial.Path);
        request.Headers.Add("DPoP", proofFactory.CreateProof(request.Method.Method, target));
        var response = await base.SendAsync(request, cancellationToken);
        if (uri.Scheme != Uri.UriSchemeHttps || request.Method != HttpMethod.Post ||
            request.Content is not FormUrlEncodedContent form ||
            response.StatusCode != System.Net.HttpStatusCode.BadRequest ||
            !response.Headers.TryGetValues("DPoP-Nonce", out var values) ||
            values.ToArray() is not [var nonce] || nonce.Length is 0 or > 512 ||
            nonce.Any(c => c < '!' || c > '~' || c is '"' or '\\'))
            return response;

        try
        {
            await response.Content.LoadIntoBufferAsync(65536, cancellationToken);
            using var doc = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(cancellationToken));
            if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("error", out var error) ||
                error.ValueKind != System.Text.Json.JsonValueKind.String || !error.ValueEquals("use_dpop_nonce"))
                return response;
        }
        catch (System.Text.Json.JsonException) { return response; }
        catch
        {
            response.Dispose();
            throw;
        }

        response.Dispose();
        using var retry = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Version = request.Version, VersionPolicy = request.VersionPolicy,
            Content = new ByteArrayContent(await form.ReadAsByteArrayAsync(cancellationToken))
        };
        foreach (var header in form.Headers) retry.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
        foreach (var header in request.Headers)
            if (!header.Key.Equals("DPoP", StringComparison.OrdinalIgnoreCase))
                retry.Headers.TryAddWithoutValidation(header.Key, header.Value);
        retry.Headers.Add("DPoP", proofFactory.CreateProof("POST", target, null, nonce));
        return await base.SendAsync(retry, cancellationToken);
    }
}
