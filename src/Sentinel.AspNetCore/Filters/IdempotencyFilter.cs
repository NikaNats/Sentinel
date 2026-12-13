using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Abstractions.Idempotency;

namespace Sentinel.AspNetCore.Filters;

/// <summary>
///     Native AOT-compatible Endpoint Filter for Redis-backed idempotency.
///     Caches the exact HTTP response bytes to ensure Stripe-style REST semantics.
/// </summary>
public sealed class IdempotencyFilter(
    IIdempotencyStore idempotencyStore,
    ILogger<IdempotencyFilter> logger) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var httpContext = context.HttpContext;

        if (!httpContext.Request.Headers.TryGetValue("Idempotency-Key", out var keyValues)
            || string.IsNullOrWhiteSpace(keyValues.ToString()))
        {
            return TypedResults.Problem(
                type: "/errors/missing-idempotency-key",
                title: "Idempotency Key Required",
                detail: "The 'Idempotency-Key' header is required for this operation.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var idempotencyKey = keyValues.ToString();
        if (!Guid.TryParse(idempotencyKey, out var requestId))
        {
            return TypedResults.Problem(
                type: "/errors/invalid-idempotency-key",
                title: "Invalid Idempotency Key",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var sub = httpContext.User.FindFirst("sub");
        if (string.IsNullOrWhiteSpace(sub?.Value))
        {
            return TypedResults.Unauthorized();
        }

        IdempotencyLease lease;
        try
        {
            lease = await IdempotencyFingerprint.CreateLeaseAsync(httpContext, sub, requestId);
        }
        catch (JsonException)
        {
            return TypedResults.BadRequest();
        }

        try
        {
            var (state, cachedResponse) = await idempotencyStore.TryAcquireAsync(
                lease,
                TimeSpan.FromMinutes(5),
                httpContext.RequestAborted);

            if (state == IdempotencyAcquireResult.Mismatch)
            {
                return TypedResults.Problem(
                    type: "/errors/idempotency-mismatch",
                    title: "Idempotency key is already bound to a different request.",
                    statusCode: StatusCodes.Status409Conflict);
            }

            if (state == IdempotencyAcquireResult.Completed)
            {
                if (cachedResponse is not null)
                {
                    return new IdempotencyReplayResult(cachedResponse);
                }

                throw new IdempotencyStoreUnavailableException("Missing cached response.");
            }

            if (state == IdempotencyAcquireResult.InProgress)
            {
                return TypedResults.Conflict(new ProblemDetails
                {
                    Type = "/errors/idempotency-conflict",
                    Title = "Request In Progress",
                    Detail = "A request with this Idempotency-Key is currently running."
                });
            }

            object? result;
            try
            {
                result = await next(context);
            }
            catch
            {
                // Release the lock so the client can retry immediately instead of receiving 409 until the
                // 5-minute acquisition TTL expires. CancellationToken.None: an aborted request must still release.
                await TryReleaseAsync(idempotencyStore, lease, logger);
                throw;
            }

            if (result is IResult iresult)
            {
                return new IdempotencySaveResult(iresult, idempotencyStore, lease, TimeSpan.FromHours(24), logger);
            }

            await idempotencyStore.ReleaseAsync(lease, httpContext.RequestAborted);
            return result;
        }
        catch (IdempotencyStoreUnavailableException ex)
        {
            logger.LogCritical(ex, "Idempotency store unavailable.");
            return TypedResults.Problem(
                type: "/errors/idempotency-unavailable",
                title: "Idempotency service unavailable",
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }
    }

    internal static async Task TryReleaseAsync(IIdempotencyStore store, IdempotencyLease lease, ILogger logger)
    {
        try
        {
            await store.ReleaseAsync(lease, CancellationToken.None);
        }
        catch (IdempotencyStoreUnavailableException ex)
        {
            logger.LogWarning(ex, "Idempotency lock release failed; the key expires with its acquisition TTL.");
        }
    }
}

internal sealed class IdempotencyReplayResult(CachedHttpResponse cachedResponse) : IResult
{
    public async Task ExecuteAsync(HttpContext httpContext)
    {
        httpContext.Response.StatusCode = cachedResponse.StatusCode;
        if (!string.IsNullOrEmpty(cachedResponse.ContentType))
        {
            httpContext.Response.ContentType = cachedResponse.ContentType;
        }

        await httpContext.Response.Body.WriteAsync(cachedResponse.Body, httpContext.RequestAborted);
    }
}

internal sealed class IdempotencySaveResult(
    IResult innerResult,
    IIdempotencyStore store,
    IdempotencyLease lease,
    TimeSpan ttl,
    ILogger logger) : IResult
{
    public async Task ExecuteAsync(HttpContext httpContext)
    {
        var originalBodyStream = httpContext.Response.Body;
        using var memoryStream = new MemoryStream();
        httpContext.Response.Body = memoryStream;

        try
        {
            await innerResult.ExecuteAsync(httpContext);

            var statusCode = httpContext.Response.StatusCode;

            if (statusCode is >= 200 and < 300)
            {
                memoryStream.Seek(0, SeekOrigin.Begin);
                var bodyBytes = memoryStream.ToArray();
                var contentType = httpContext.Response.ContentType ?? "application/json";

                var cachedResponse = new CachedHttpResponse(statusCode, contentType, bodyBytes);

                await store.MarkCompletedAsync(lease, cachedResponse, ttl, httpContext.RequestAborted);
            }
            else
            {
                await store.ReleaseAsync(lease, httpContext.RequestAborted);
            }
        }
        catch (IdempotencyStoreUnavailableException ex)
        {
            // A failed completion may already have committed. Never replay an unconfirmed success
            // or release a possibly active lease while the outcome is uncertain.
            logger.LogError(ex, "Failed to persist idempotency result.");
            httpContext.Response.Clear();
            httpContext.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }
        finally
        {
            httpContext.Response.Body = originalBodyStream;
        }

        memoryStream.Seek(0, SeekOrigin.Begin);
        await memoryStream.CopyToAsync(originalBodyStream, httpContext.RequestAborted);
    }
}
