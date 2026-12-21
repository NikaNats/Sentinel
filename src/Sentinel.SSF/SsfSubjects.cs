using System.Text.Json;

namespace Sentinel.SSF;

/// <summary>
///     Reads RFC 9493 subject identifiers (<c>sub_id</c>) and decides which local session or user an event is about.
/// </summary>
internal static class SsfSubjects
{
    /// <summary>
    ///     The session named by a <c>session-revoked</c> event: the <c>session</c> member of a complex subject, or a
    ///     simple <c>opaque</c> subject, which identifies the session itself (CAEP 1.0 section 3.1).
    /// </summary>
    public static string? FindSessionId(JsonElement subjectId)
    {
        if (IsComplex(subjectId))
        {
            return TryGetObject(subjectId, "session", out var session) ? OpaqueId(session) : null;
        }

        return OpaqueId(subjectId);
    }

    /// <summary>Whether a complex subject limits the event to a session, so it must not be widened to the user.</summary>
    public static bool NamesSession(JsonElement subjectId) =>
        IsComplex(subjectId) && subjectId.TryGetProperty("session", out _);

    /// <summary>The local <c>sub</c> of the user named by the identifier, or null when it cannot be determined.</summary>
    public static async ValueTask<string?> ResolveUserAsync(
        JsonElement subjectId,
        SsfEventToken token,
        IReadOnlyCollection<string> trustedIssuers,
        ISsfSubjectResolver? resolver,
        CancellationToken ct)
    {
        if (IsComplex(subjectId))
        {
            return TryGetObject(subjectId, "user", out var user)
                ? await ResolveUserAsync(user, token, trustedIssuers, resolver, ct)
                : null;
        }

        if (GetString(subjectId, "format") == "aliases")
        {
            if (!subjectId.TryGetProperty("identifiers", out var identifiers)
                || identifiers.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            foreach (var identifier in identifiers.EnumerateArray())
            {
                // RFC 9493 section 3.2.8: an aliases identifier must not contain another one.
                if (identifier.ValueKind != JsonValueKind.Object || GetString(identifier, "format") == "aliases")
                {
                    continue;
                }

                var alias = await ResolveUserAsync(identifier, token, trustedIssuers, resolver, ct);
                if (alias is not null)
                {
                    return alias;
                }
            }

            return null;
        }

        if (OpaqueId(subjectId) is { } id)
        {
            return id;
        }

        // The same "sub" at two issuers can be two people, so only a trusted issuer's value is used as is.
        if (GetString(subjectId, "format") == "iss_sub"
            && GetString(subjectId, "iss") is { } issuer
            && GetString(subjectId, "sub") is { } subject
            && (string.Equals(issuer, token.Issuer, StringComparison.Ordinal) || trustedIssuers.Contains(issuer)))
        {
            return subject;
        }

        if (resolver is null)
        {
            return null;
        }

        var resolved = await resolver.ResolveAsync(subjectId, token, ct);
        return string.IsNullOrWhiteSpace(resolved) ? null : resolved;
    }

    public static string? OpaqueId(JsonElement identifier) =>
        GetString(identifier, "format") == "opaque" ? GetString(identifier, "id") : null;

    // SSF 1.0 section 3.3: "complex" is the format of a subject whose members are simple subjects.
    private static bool IsComplex(JsonElement subjectId) => GetString(subjectId, "format") == "complex";

    private static bool TryGetObject(JsonElement element, string name, out JsonElement value) =>
        element.TryGetProperty(name, out value) && value.ValueKind == JsonValueKind.Object;

    private static string? GetString(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object
        && element.TryGetProperty(name, out var value)
        && value.ValueKind == JsonValueKind.String
        && !string.IsNullOrWhiteSpace(value.GetString())
            ? value.GetString()
            : null;
}
