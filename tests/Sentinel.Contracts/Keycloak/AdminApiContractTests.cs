using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Sentinel.Contracts.Shared;

namespace Sentinel.Contracts.Keycloak;

/// <summary>
///     CONTRACT: Keycloak Admin REST API Response Shapes.
///
///     Sentinel's session revocation, user management and federation services
///     parse these JSON shapes. A field rename in a Keycloak update breaks them
///     silently.
///
///     Constitution Ref: §II.6 (Session Management), §II.7 (Multi-Tenancy).
/// </summary>
[Collection(KeycloakContractCollection.Name)]
[ContractVersion("CONTRACT-001", "1.0", Target = "Keycloak 26.6.4")]
public sealed class AdminApiContractTests(KeycloakContractFixture fixture)
{
    private readonly KeycloakContractFixture _fixture = fixture;

    [Fact(DisplayName = "CONTRACT: user sessions describe id/start/lastAccess/ipAddress")]
    public async Task AdminApi_GetUserSessions_ReturnsExpectedSessionSchema()
    {
        await GetUserSessionAsyncAssertingSuccess();
        var userId = await FindUserUserIdAsync();

        var response = await _fixture.SendAdminAsync(HttpMethod.Get, $"/users/{userId}/sessions", cancellationToken: TestContext.Current.CancellationToken);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var content = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        using var document = JsonDocument.Parse(content);

        document.RootElement.ValueKind.Should().Be(JsonValueKind.Array);
        document.RootElement.GetArrayLength().Should().BeGreaterThan(0,
            "the password-grant login must create a real session (contract discovery)");

        var session = document.RootElement[0];
        foreach (var field in new[] { "id", "start", "lastAccess", "ipAddress" })
        {
            session.TryGetProperty(field, out _).Should().BeTrue(
                $"session MUST contain '{field}' (KeycloakAuthRevocationService depends on it)");
        }
    }

    [Fact(DisplayName = "CONTRACT: admin API rejects anonymous requests with 401")]
    public async Task AdminApi_WithoutAuthToken_Returns401()
    {
        var response = await _fixture.HttpClient.GetAsync($"{_fixture.AdminBaseUrl}/users", TestContext.Current.CancellationToken);
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized,
            "Admin API MUST reject unauthenticated requests");
    }

    // ─── Helpers ────────────────────────────────────────────────────────

    private static StringContent UserPayload(string username) => new(
        JsonSerializer.Serialize(
            new KeycloakContractUserPayload(
                username,
                true,
                true,
                $"{username}@contract-test.local",
                []),
            KeycloakContractJsonContext.Default.KeycloakContractUserPayload),
        Encoding.UTF8, "application/json");

    private async Task<string> CreateUserReturningIdAsync()
    {
        var username = $"contract-del-{Guid.NewGuid():N}";
        var response = await _fixture.SendAdminAsync(HttpMethod.Post, "/users", UserPayload(username));
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        return response.Headers.Location!.ToString().Split('/').Last();
    }

    private async Task<string> FindUserUserIdAsync()
    {
        var response = await _fixture.SendAdminAsync(
            HttpMethod.Get, $"/users?username=contract-user&exact=true", cancellationToken: TestContext.Current.CancellationToken);
        response.EnsureSuccessStatusCode();

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        document.RootElement.GetArrayLength().Should().BeGreaterThan(0, "contract-user must exist");
        return document.RootElement[0].GetProperty("id").GetString()!;
    }

    /// <summary>
    ///     Performs the interactive login so a user session actually exists.
    ///     ROPC is prohibited by the realm client policy (§II.1), so sessions
    ///     only come from the authorization-code flow.
    /// </summary>
    private async Task GetUserSessionAsync()
    {
        await _fixture.LoginInteractiveAsync();
    }

    private async Task GetUserSessionAsyncAssertingSuccess()
    {
        await GetUserSessionAsync();
    }
}