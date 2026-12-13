using System.Buffers.Binary;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sentinel.Security.Abstractions.Idempotency;

namespace Sentinel.AspNetCore.Filters;

internal static class IdempotencyFingerprint
{
    public static async Task<IdempotencyLease> CreateLeaseAsync(HttpContext context, Claim subject, Guid requestId)
    {
        var request = context.Request;
        var user = context.User;
        var scope = HashFields(user.FindFirst("iss")?.Value ?? subject.Issuer, subject.Value,
            user.FindFirst("tenant_id")?.Value, user.FindFirst("tid")?.Value, user.FindFirst("azp")?.Value,
            user.FindFirst("client_id")?.Value);
        var key = $"idempotency:{scope}:{requestId:N}";
        var bodyHash = await HashBodyAsync(request, context.RequestAborted);
        var fingerprint = HashFields(request.Method, request.Host.Value, request.PathBase.Value,
            request.Path.Value, request.QueryString.Value, request.ContentType, bodyHash);
        return new IdempotencyLease(key, fingerprint);
    }

    private static string HashFields(params string?[] fields)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[sizeof(int)];
        foreach (var field in fields)
        {
            var bytes = Encoding.UTF8.GetBytes(field ?? string.Empty);
            BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }

        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static async Task<string> HashBodyAsync(HttpRequest request, CancellationToken ct)
    {
        var body = request.Body;
        if (!body.CanSeek)
        {
            throw new InvalidOperationException("Use RequireIdempotency() to enable buffering before body binding.");
        }

        var position = body.Position;
        try
        {
            body.Position = 0;
            if (!request.HasJsonContentType() || request.ContentLength == 0)
            {
                return Convert.ToHexString(await SHA256.HashDataAsync(body, ct));
            }

            using var document = await JsonDocument.ParseAsync(body, cancellationToken: ct);
            using var canonical = new MemoryStream();
            using (var writer = new Utf8JsonWriter(canonical))
            {
                WriteCanonical(writer, document.RootElement);
            }

            return Convert.ToHexString(SHA256.HashData(canonical.GetBuffer().AsSpan(0, (int)canonical.Length)));
        }
        finally
        {
            body.Position = position;
        }
    }

    // JSON object order and whitespace are immaterial. Preserve array order and exact numeric precision.
    private static void WriteCanonical(Utf8JsonWriter writer, JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var property in value.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    if (!names.Add(property.Name))
                    {
                        throw new JsonException("Ambiguous duplicate JSON property.");
                    }

                    writer.WritePropertyName(property.Name);
                    WriteCanonical(writer, property.Value);
                }

                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in value.EnumerateArray())
                {
                    WriteCanonical(writer, item);
                }

                writer.WriteEndArray();
                break;
            default:
                value.WriteTo(writer);
                break;
        }
    }
}
