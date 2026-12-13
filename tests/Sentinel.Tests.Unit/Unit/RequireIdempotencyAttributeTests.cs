using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Sentinel.AspNetCore.Filters;
using Sentinel.AspNetCore.Stores;
using Sentinel.Security.Abstractions.Idempotency;

namespace Sentinel.Tests.Unit.Unit;

public sealed class RequireIdempotencyAttributeTests
{
    [Fact]
    public async Task InvokeAsync_WhenHeaderMissing_ReturnsBadRequest()
    {
        var store = new Mock<IIdempotencyStore>();
        var filter = CreateFilter(store);
        var context = CreateContext();

        var result = await filter.InvokeAsync(context,
            _ => throw new InvalidOperationException("should not execute"));

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status400BadRequest, status.StatusCode);
    }

    [Fact]
    public async Task InvokeAsync_WhenDuplicateKey_ReturnsConflict()
    {
        var store = new Mock<IIdempotencyStore>();

        store.Setup(x => x.TryAcquireAsync(
                It.IsAny<IdempotencyLease>(),
                It.IsAny<TimeSpan>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((IdempotencyAcquireResult.InProgress, (CachedHttpResponse?)null));

        var filter = CreateFilter(store);
        var context = CreateContext();
        context.HttpContext.Request.Headers["Idempotency-Key"] = "6f836f95-7f22-4eb9-b854-8e8be2df40e8";

        var result = await filter.InvokeAsync(context,
            _ => throw new InvalidOperationException("should not execute"));

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status409Conflict, status.StatusCode);
    }

    [Fact(DisplayName = "✓ Stripe-Style: Replays exact cached response instead of returning empty 204")]
    public async Task InvokeAsync_WhenDuplicateCompletedRequest_ReplaysCachedResponse()
    {
        var store = new Mock<IIdempotencyStore>();
        var cachedResponse = new CachedHttpResponse(201, "application/json", "{\"id\":\"doc-123\"}"u8.ToArray());

        store.Setup(x => x.TryAcquireAsync(
                It.IsAny<IdempotencyLease>(),
                It.IsAny<TimeSpan>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((IdempotencyAcquireResult.Completed, cachedResponse));

        var filter = CreateFilter(store);
        var context = CreateContext();
        context.HttpContext.Request.Headers["Idempotency-Key"] = "a8a67f6f-7f6f-4f71-b3a6-6bce6f04c6d2";

        context.HttpContext.Response.Body = new MemoryStream();

        var result = await filter.InvokeAsync(context,
            _ => throw new InvalidOperationException("should not execute"));

        var replayResult = Assert.IsType<IdempotencyReplayResult>(result);
        await replayResult.ExecuteAsync(context.HttpContext);

        Assert.Equal(StatusCodes.Status201Created, context.HttpContext.Response.StatusCode);
        Assert.Equal("application/json", context.HttpContext.Response.ContentType);
    }

    [Fact(DisplayName = "✓ Captures stream successfully and marks completed in the store")]
    public async Task InvokeAsync_WhenSuccessfulRequest_StoresIdempotencyKey()
    {
        var store = new Mock<IIdempotencyStore>();
        store.Setup(x => x.TryAcquireAsync(
                It.IsAny<IdempotencyLease>(),
                It.IsAny<TimeSpan>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((IdempotencyAcquireResult.Acquired, (CachedHttpResponse?)null));

        store.Setup(x => x.MarkCompletedAsync(
                It.IsAny<IdempotencyLease>(),
                It.IsAny<CachedHttpResponse>(),
                It.IsAny<TimeSpan>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var filter = CreateFilter(store);
        var context = CreateContext();
        context.HttpContext.Request.Headers["Idempotency-Key"] = "13b33980-5b58-4974-b080-bb4ecff97327";

        var okResult = Microsoft.AspNetCore.Http.Results.Text("""{"status":"ok"}""", "application/json");

        var result = await filter.InvokeAsync(context,
            _ => ValueTask.FromResult<object?>(okResult));

        var saveResult = Assert.IsType<IdempotencySaveResult>(result);
        await saveResult.ExecuteAsync(context.HttpContext);

        store.Verify(x => x.MarkCompletedAsync(
                It.IsAny<IdempotencyLease>(),
                It.IsAny<CachedHttpResponse>(),
                It.IsAny<TimeSpan>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact(DisplayName = "✓ Endpoint exception releases the lock so retries are not blocked by 409")]
    public async Task InvokeAsync_WhenEndpointThrows_ReleasesLockAndRethrows()
    {
        var store = new Mock<IIdempotencyStore>();
        store.Setup(x => x.TryAcquireAsync(
                It.IsAny<IdempotencyLease>(),
                It.IsAny<TimeSpan>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((IdempotencyAcquireResult.Acquired, (CachedHttpResponse?)null));

        var filter = CreateFilter(store);
        var context = CreateContext();
        context.HttpContext.Request.Headers["Idempotency-Key"] = "6f836f95-7f22-4eb9-b854-8e8be2df40e8";

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await filter.InvokeAsync(context, _ => throw new InvalidOperationException("endpoint failure")));

        store.Verify(x => x.ReleaseAsync(
                It.Is<IdempotencyLease>(x => x.Key.EndsWith(":6f836f957f224eb9b8548e8be2df40e8", StringComparison.Ordinal)),
                CancellationToken.None),
            Times.Once);
    }

    [Theory]
    [InlineData("PUT", "/transfer", """{"a":1,"b":2}""", 409)]
    [InlineData("POST", "/other", """{"a":1,"b":2}""", 409)]
    [InlineData("POST", "/transfer", """{"a":1,"b":3}""", 409)]
    [InlineData("POST", "/transfer", """{ "b":2, "a":1 }""", 200)]
    [InlineData("POST", "/transfer", """{"a":1,"a":2}""", 400)]
    public async Task Reuse_ValidatesMethodTargetAndCanonicalBody(string method, string path, string json, int expected)
    {
        var filter = new IdempotencyFilter(new InMemoryIdempotencyStore(), NullLogger<IdempotencyFilter>.Instance);
        var key = Guid.NewGuid();
        var first = CreateContext();
        var second = CreateContext();
        foreach (var context in new[] { first, second })
        {
            var request = context.HttpContext.Request;
            request.Method = context == first ? "POST" : method;
            request.Path = context == first ? "/transfer" : path;
            request.ContentType = "application/json";
            request.Headers["Idempotency-Key"] = key.ToString(context == first ? "N" : "D");
            request.Body = new MemoryStream(context == first
                ? """{"a":1,"b":2}"""u8.ToArray()
                : System.Text.Encoding.UTF8.GetBytes(json));
            request.Body.Position = request.Body.Length;
            context.HttpContext.Response.Body = new MemoryStream();
        }

        var result = await filter.InvokeAsync(first, _ => ValueTask.FromResult<object?>(TypedResults.Text("ok")));
        await Assert.IsType<IdempotencySaveResult>(result).ExecuteAsync(first.HttpContext);
        var replay = await filter.InvokeAsync(second, _ => throw new InvalidOperationException("must not execute"));
        Assert.Equal(second.HttpContext.Request.Body.Length, second.HttpContext.Request.Body.Position);
        if (expected == 200)
        {
            await Assert.IsType<IdempotencyReplayResult>(replay).ExecuteAsync(second.HttpContext);
            Assert.Equal("ok"u8.ToArray(), ((MemoryStream)second.HttpContext.Response.Body).ToArray());
        }
        else
        {
            Assert.Equal(expected, Assert.IsAssignableFrom<IStatusCodeHttpResult>(replay).StatusCode);
        }
    }

    [Fact]
    public async Task Reuse_SameSubjectInDifferentIssuers_DoesNotShareResults()
    {
        var filter = new IdempotencyFilter(new InMemoryIdempotencyStore(), NullLogger<IdempotencyFilter>.Instance);
        var key = Guid.NewGuid().ToString();
        foreach (var issuer in new[] { "one", "two" })
        {
            var context = CreateContext();
            var http = context.HttpContext;
            ((ClaimsIdentity)http.User.Identity!).AddClaim(new Claim("iss", issuer));
            http.Request.Headers["Idempotency-Key"] = key;
            http.Response.Body = new MemoryStream();
            var result = await filter.InvokeAsync(context, _ => ValueTask.FromResult<object?>(TypedResults.Text(issuer)));
            await Assert.IsType<IdempotencySaveResult>(result).ExecuteAsync(http);
            Assert.Equal(issuer, System.Text.Encoding.UTF8.GetString(((MemoryStream)http.Response.Body).ToArray()));
        }
    }

    [Fact]
    public async Task LostLease_DoesNotForwardUnconfirmedSuccess()
    {
        var store = new Mock<IIdempotencyStore>(MockBehavior.Strict);
        store.Setup(s => s.MarkCompletedAsync(It.IsAny<IdempotencyLease>(), It.IsAny<CachedHttpResponse>(),
                It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new Sentinel.Security.Abstractions.Exceptions.IdempotencyStoreUnavailableException("Expired"));
        var context = CreateContext().HttpContext;
        context.Response.Body = new MemoryStream();
        var result = new IdempotencySaveResult(TypedResults.Text("ok"), store.Object,
            new IdempotencyLease("key", "fingerprint"), TimeSpan.FromHours(1), NullLogger.Instance);
        await result.ExecuteAsync(context);
        Assert.Equal(503, context.Response.StatusCode);
        Assert.Equal(0, context.Response.Body.Length);
        store.VerifyAll();
    }

    private static IdempotencyFilter CreateFilter(Mock<IIdempotencyStore> store)
        => new(store.Object, NullLogger<IdempotencyFilter>.Instance);

    private static TestEndpointFilterInvocationContext CreateContext()
    {
        var services = new ServiceCollection();

        services.AddLogging();

        var httpContext = new DefaultHttpContext
        {
            RequestServices = services.BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "user-1")], "test"))
        };

        return new TestEndpointFilterInvocationContext(httpContext);
    }

    private sealed class TestEndpointFilterInvocationContext(HttpContext httpContext) : EndpointFilterInvocationContext
    {
        private readonly object?[] _arguments = [];

        public override HttpContext HttpContext { get; } = httpContext;

        public override IList<object?> Arguments => _arguments;

        public override T GetArgument<T>(int index) => (T)_arguments[index]!;
    }
}
