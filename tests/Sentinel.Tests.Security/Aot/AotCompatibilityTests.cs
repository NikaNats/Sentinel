using System.Text.Json;
using System.Text.Json.Serialization;
using FluentAssertions;
using Sentinel.Application;
using Sentinel.Application.Auth.Models;
using Sentinel.Domain.Auth.Rar;
using Sentinel.RAR;

namespace Sentinel.Tests.Security.Aot;

/// <summary>
///     Native AOT Trim-Safety Compliance Tests
///     This test suite exercises every JSON-bound model used in the security pipeline
///     with their owning JSON source-gen contexts. In a Native AOT environment with aggressive trimming,
///     any model missing from the source-generated context will throw NotSupportedException
///     or InvalidOperationException at runtime.
///     Why This Matters:
///     - Native AOT strips reflection and unused code at compile time
///     - If a model isn't in the JSON context, JsonSerializer has no metadata to deserialize it
///     - Traditional reflection-based serialization doesn't work in AOT
///     - This test must pass BEFORE shipping to production (non-negotiable)
///     Architect's Note: This is a "compile-time gate"; failure means the binary is broken.
///     Every security-critical model MUST be tested here.
/// </summary>
public sealed class AotCompatibilityTests
{
    /// <summary>
    ///     Test: AuthorizationDetail (RAR) can round-trip through JSON using RarJsonContext.
    ///     Security Impact: Rich Authorization Requests require deserialization of
    ///     AuthorizationDetail objects. AOT trimming must preserve this type.
    /// </summary>
    [Fact]
    public void Verify_AuthorizationDetail_IsTrimSafe()
    {
        // Arrange: Create financial authorization detail
        var instance = new AuthorizationDetail("urn:openbanking:params:acr:value:financial")
        {
            TransactionId = "txn_2026_001",
            Amount = 150.50m,
            Currency = "USD"
        };

        // Act: Serialize with RAR-owned context
        var json = JsonSerializer.Serialize(
            instance,
            typeof(AuthorizationDetail),
            RarJsonContext.Default);

        // Act: Deserialize with RAR-owned context
        var deserialized = JsonSerializer.Deserialize(
            json,
            typeof(AuthorizationDetail),
            RarJsonContext.Default);

        // Assert
        deserialized.Should().NotBeNull();
        deserialized.Should().BeOfType<AuthorizationDetail>();

        var detail = (AuthorizationDetail)deserialized!;
        detail.Type.Should().Be("urn:openbanking:params:acr:value:financial");
        detail.TransactionId.Should().Be("txn_2026_001");
        detail.Amount.Should().Be(150.50m,
            "Decimal precision must be preserved (critical for financial auth)");
        detail.Currency.Should().Be("USD");
    }

    /// <summary>
    ///     Test: Array of AuthorizationDetail can round-trip using RarJsonContext.
    ///     Security Impact: Multiple authorization details in a single request.
    ///     If array type isn't in context, batch requests fail.
    /// </summary>
    [Fact]
    public void Verify_AuthorizationDetailArray_IsTrimSafe()
    {
        // Arrange: Create array with multiple details
        var instances = new[]
        {
            new AuthorizationDetail("urn:openbanking:params:acr:value:financial")
            {
                TransactionId = "txn_first",
                Amount = 100m,
                Currency = "USD"
            },
            new AuthorizationDetail("urn:openbanking:params:acr:value:financial")
            {
                TransactionId = "txn_second",
                Amount = 200m,
                Currency = "EUR"
            }
        };

        // Act: Serialize array with RAR-owned context
        var json = JsonSerializer.Serialize(
            instances,
            typeof(AuthorizationDetail[]),
            RarJsonContext.Default);

        // Act: Deserialize array with RAR-owned context
        var deserialized = JsonSerializer.Deserialize(
            json,
            typeof(AuthorizationDetail[]),
            RarJsonContext.Default);

        // Assert
        deserialized.Should().NotBeNull();
        deserialized.Should().BeOfType<AuthorizationDetail[]>();

        var details = (AuthorizationDetail[])deserialized!;
        details.Should().HaveCount(2,
            "Array length must be preserved");
        details[0].TransactionId.Should().Be("txn_first");
        details[1].Amount.Should().Be(200m);
    }

    /// <summary>
    ///     Test: Dictionary&lt;string, object&gt; (generic claim/property bags) can round-trip.
    ///     Security Impact: Many OAuth2 flows use untyped dictionaries for additional parameters.
    ///     If Dictionary type isn't in context, claim transformation fails.
    /// </summary>
    [Fact]
    public void Verify_DictionaryStringObject_IsTrimSafe()
    {
        // Arrange: Create untyped dictionary (common in OAuth2 responses)
        var instance = new Dictionary<string, object>
        {
            ["access_token"] = "token_value",
            ["token_type"] = "DPoP",
            ["expires_in"] = 3600,
            ["custom_claim"] = 12345,
            ["nested"] = new Dictionary<string, object>
            {
                ["key"] = "value"
            }
        };

        // Act: Serialize
        var json = JsonSerializer.Serialize(
            instance,
            typeof(Dictionary<string, object>),
            ApplicationJsonContext.Default);

        // Act: Deserialize
        var deserialized = JsonSerializer.Deserialize(
            json,
            typeof(Dictionary<string, object>),
            ApplicationJsonContext.Default);

        // Assert
        deserialized.Should().NotBeNull();
        deserialized.Should().BeOfType<Dictionary<string, object>>();

        var dict = (Dictionary<string, object>)deserialized!;
        dict.Should().ContainKey("access_token",
            "Token field must survive serialization");
        dict["token_type"].Should().BeOfType<JsonElement>();
        ((JsonElement)dict["token_type"]).GetString().Should().Be("DPoP");
        dict["expires_in"].Should().BeOfType<JsonElement>();
        ((JsonElement)dict["expires_in"]).GetInt32().Should().Be(3600);
    }

    /// <summary>
    ///     Test: Verify ApplicationJsonContext is properly initialized (not null).
    ///     Security Impact: Source generators sometimes fail silently if not properly
    ///     configured. This catches that at test time, not production time.
    /// </summary>
    [Fact]
    public void Verify_ApplicationJsonContext_IsInitialized()
    {
        // Arrange & Act
        var context = ApplicationJsonContext.Default;

        // Assert
        context.Should().NotBeNull(
            "ApplicationJsonContext.Default must be initialized (check partial class implementation)");

        // Verify context has expected type info
        var typeInfo = context.GetTypeInfo(typeof(Dictionary<string, object>));
        typeInfo.Should().NotBeNull(
            "Dictionary<string, object> type info must be available in context");
    }

    /// <summary>
    ///     Test: Verify no exceptions are thrown during JSON operations.
    ///     Security Impact: NotSupportedException during deserialization indicates
    ///     trimmed type. This test catches that before production.
    /// </summary>
    [Fact]
    public void Verify_NoNotSupportedExceptions_OnTrimSafeTypes()
    {
        // Arrange: Collection of types that MUST be trim-safe
        var testCases = new (Type Type, object Instance, JsonSerializerContext Context)[]
        {
            (
                typeof(AuthorizationDetail),
                new AuthorizationDetail("test") { TransactionId = "txn", Amount = 1m, Currency = "USD" },
                RarJsonContext.Default
            ),
            (
                typeof(AuthorizationDetail[]),
                new[] { new AuthorizationDetail("test") { TransactionId = "txn", Amount = 1m, Currency = "USD" } },
                RarJsonContext.Default
            ),
            (
                typeof(Dictionary<string, object>),
                new Dictionary<string, object> { ["key"] = "value" },
                ApplicationJsonContext.Default
            )
        };

        // Act & Assert: No NotSupportedException thrown
        for (var i = 0; i < testCases.Length; i++)
        {
            var type = testCases[i].Type;
            var instance = testCases[i].Instance;
            var context = testCases[i].Context;

            // This should NOT throw NotSupportedException (trimmed type)
            var json = JsonSerializer.Serialize(
                instance,
                type,
                context);

            json.Should().NotBeNullOrWhiteSpace(
                $"Type {type.Name} must serialize successfully in AOT");

            // Deserialization should also not throw
            var deserialized = JsonSerializer.Deserialize(
                json,
                type,
                context);

            deserialized.Should().NotBeNull(
                $"Type {type.Name} must deserialize successfully in AOT");
        }
    }

}
