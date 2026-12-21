using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.Extensions.Options;
using Sentinel.Application.Auth.Interfaces;
using Sentinel.Application.Auth.Models;

namespace Sentinel.Keycloak;

public sealed class KeycloakAuthRevocationService(
    HttpClient httpClient,
    IHttpClientFactory httpClientFactory,
    KeycloakAdminTokenProvider adminTokenProvider,
    IOptions<KeycloakOptions> options,
    ILogger<KeycloakAuthRevocationService> logger) : IAuthRevocationService
{
    private readonly KeycloakOptions keycloakOptions = options.Value;

    public async Task<IReadOnlyCollection<UserSessionInfo>> GetActiveSessionsAsync(string subjectId,
        CancellationToken ct) => await TryGetActiveSessionsAsync(subjectId, ct) ?? [];

    public async Task<IReadOnlyCollection<UserSessionInfo>?> TryGetActiveSessionsAsync(string subjectId,
        CancellationToken ct)
    {
        var adminContext = await TryResolveAdminContextAsync(ct);
        if (adminContext is null)
        {
            return null;
        }

        var sessionsEndpoint = new Uri(adminContext.AdminRealmEndpoint,
            $"users/{Uri.EscapeDataString(subjectId)}/sessions");

        try
        {
            using var response = await SendAdminAsync(HttpMethod.Get, sessionsEndpoint, adminContext.AdminToken, ct);
            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            var sessions = await response.Content.ReadFromJsonAsync(
                KeycloakJsonContext.Default.ListKeycloakSessionResponse,
                ct);
            if (sessions is null)
            {
                return null;
            }

            return sessions
                .Where(x => !string.IsNullOrWhiteSpace(x.Id))
                .Select(x => new UserSessionInfo(
                    x.Id!,
                    x.IpAddress,
                    FromUnixMilliseconds(x.Start),
                    FromUnixMilliseconds(x.LastAccess),
                    x.Clients.Keys.ToArray()))
                .ToArray();
        }
#pragma warning disable CA1031 // Intentional catch-all: admin API failures are reported as "unknown" (null).
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to list active sessions.");
            return null;
        }
#pragma warning restore CA1031
    }

    public async Task<bool> RevokeSessionAsync(string subjectId, string sessionId, CancellationToken ct)
    {
        // Keycloak deletes by realm-wide session id. Authorize against the subject first.
        if (string.IsNullOrWhiteSpace(subjectId) || subjectId is "." or ".." ||
            string.IsNullOrWhiteSpace(sessionId) || sessionId is "." or "..")
        {
            return false;
        }

        var sessions = await GetActiveSessionsAsync(subjectId, ct);
        if (!sessions.Any(s => string.Equals(s.SessionId, sessionId, StringComparison.Ordinal)))
        {
            return false;
        }

        var adminContext = await TryResolveAdminContextAsync(ct);
        if (adminContext is null)
        {
            return false;
        }

        var endpoint = new Uri(adminContext.AdminRealmEndpoint, $"sessions/{Uri.EscapeDataString(sessionId)}");

        try
        {
            using var response = await SendAdminAsync(HttpMethod.Delete, endpoint, adminContext.AdminToken, ct);
            return response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NoContent;
        }
#pragma warning disable CA1031 // Intentional catch-all: session revocation failures should be surfaced as unsuccessful result, not throw.
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to revoke session.");
            return false;
        }
#pragma warning restore CA1031
    }

    public async Task<bool> RevokeCurrentSessionAsync(string refreshToken, CancellationToken ct)
    {
        var authority = keycloakOptions.Authority.TrimEnd('/');
        var clientId = keycloakOptions.Audience;

        if (string.IsNullOrWhiteSpace(authority) || string.IsNullOrWhiteSpace(clientId))
        {
            logger.LogWarning("Revocation skipped because Keycloak authority or audience configuration is missing.");
            return false;
        }

        var revokeEndpoint = $"{authority}/protocol/openid-connect/revoke";
        var requestBody = new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("client_id", clientId),
            new KeyValuePair<string, string>("token", refreshToken),
            new KeyValuePair<string, string>("token_type_hint", "refresh_token")
        ]);

        using var request = new HttpRequestMessage(HttpMethod.Post, revokeEndpoint) { Content = requestBody };

        try
        {
            using var response = await httpClient.SendAsync(request, ct);
            if (response.IsSuccessStatusCode)
            {
                logger.LogInformation("Current session revoked in Keycloak.");
                return true;
            }

            logger.LogWarning("Keycloak returned status {StatusCode} during current session revocation.",
                (int)response.StatusCode);
            return false;
        }
#pragma warning disable CA1031 // Intentional catch-all: revoke endpoint failures should fail closed and preserve controller flow.
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to reach Keycloak for current session revocation.");
            return false;
        }
#pragma warning restore CA1031
    }

    public async Task<bool> RevokeAllSessionsAsync(string subjectId, CancellationToken ct)
    {
        var authority = keycloakOptions.Authority.TrimEnd('/');
        if (string.IsNullOrWhiteSpace(authority)
            || !KeycloakAuthorityEndpoints.TryBuild(authority, out _, out var adminRealmEndpoint))
        {
            logger.LogWarning("Global logout skipped because Keycloak authority configuration is missing or invalid.");
            return false;
        }

        var adminAccessToken = await adminTokenProvider.GetAccessTokenAsync(ct);
        if (string.IsNullOrWhiteSpace(adminAccessToken))
        {
            logger.LogWarning("Global logout skipped because Keycloak admin token could not be acquired.");
            return false;
        }

        var adminLogoutEndpoint = new Uri(adminRealmEndpoint, $"users/{Uri.EscapeDataString(subjectId)}/logout");

        try
        {
            using var response = await SendAdminAsync(HttpMethod.Post, adminLogoutEndpoint, adminAccessToken, ct);
            if (response.IsSuccessStatusCode)
            {
                logger.LogInformation("Global logout executed.");
                return true;
            }

            logger.LogWarning("Keycloak returned status {StatusCode} during global logout.", (int)response.StatusCode);
            return false;
        }
#pragma warning disable CA1031 // Intentional catch-all: global logout failures should return false without crashing request pipeline.
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to execute global logout.");
            return false;
        }
#pragma warning restore CA1031
    }

    public async Task<bool> DeleteAccountAsync(string subjectId, CancellationToken ct)
    {
        var authority = keycloakOptions.Authority.TrimEnd('/');
        if (string.IsNullOrWhiteSpace(authority)
            || !KeycloakAuthorityEndpoints.TryBuild(authority, out _, out var adminRealmEndpoint))
        {
            logger.LogWarning(
                "Account deletion skipped because Keycloak authority configuration is missing or invalid.");
            return false;
        }

        var adminAccessToken = await adminTokenProvider.GetAccessTokenAsync(ct);
        if (string.IsNullOrWhiteSpace(adminAccessToken))
        {
            logger.LogWarning("Account deletion skipped because Keycloak admin token could not be acquired.");
            return false;
        }

        var deleteEndpoint = new Uri(adminRealmEndpoint, $"users/{Uri.EscapeDataString(subjectId)}");
        try
        {
            using var response = await SendAdminAsync(HttpMethod.Delete, deleteEndpoint, adminAccessToken, ct);
            if (response.IsSuccessStatusCode)
            {
                logger.LogInformation("User deleted from Keycloak.");
                return true;
            }

            logger.LogWarning("Keycloak returned status {StatusCode} during account deletion.", (int)response.StatusCode);
            return false;
        }
#pragma warning disable CA1031 // Intentional catch-all: account deletion failures should be reported as unsuccessful result.
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to delete account.");
            return false;
        }
#pragma warning restore CA1031
    }

    /// <summary>
    ///     Sends an admin API request. A 401 means the cached admin token was revoked or rotated before its
    ///     expiry: drop it and retry once with a fresh token instead of failing every admin call until expiry.
    /// </summary>
    private async Task<HttpResponseMessage> SendAdminAsync(HttpMethod method, Uri endpoint, string adminToken,
        CancellationToken ct)
    {
        var adminHttpClient = httpClientFactory.CreateClient("keycloak-admin");
        var response = await SendWithTokenAsync(adminHttpClient, method, endpoint, adminToken, ct);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return response;
        }

        adminTokenProvider.Invalidate(adminToken);
        var freshToken = await adminTokenProvider.GetAccessTokenAsync(ct);
        if (string.IsNullOrWhiteSpace(freshToken) || string.Equals(freshToken, adminToken, StringComparison.Ordinal))
        {
            return response;
        }

        response.Dispose();
        return await SendWithTokenAsync(adminHttpClient, method, endpoint, freshToken, ct);
    }

    private static async Task<HttpResponseMessage> SendWithTokenAsync(HttpClient client, HttpMethod method,
        Uri endpoint, string token, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, endpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request, ct);
    }

    private async Task<AdminContext?> TryResolveAdminContextAsync(CancellationToken ct)
    {
        var authority = keycloakOptions.Authority.TrimEnd('/');
        if (string.IsNullOrWhiteSpace(authority)
            || !KeycloakAuthorityEndpoints.TryBuild(authority, out _, out var adminRealmEndpoint))
        {
            return null;
        }

        var adminToken = await adminTokenProvider.GetAccessTokenAsync(ct);
        if (string.IsNullOrWhiteSpace(adminToken))
        {
            return null;
        }

        return new AdminContext(adminRealmEndpoint, adminToken);
    }

    private static DateTimeOffset? FromUnixMilliseconds(long? unixMilliseconds)
    {
        if (unixMilliseconds is null || unixMilliseconds <= 0)
        {
            return null;
        }

        return DateTimeOffset.FromUnixTimeMilliseconds(unixMilliseconds.Value);
    }

    private sealed record AdminContext(Uri AdminRealmEndpoint, string AdminToken);
}
