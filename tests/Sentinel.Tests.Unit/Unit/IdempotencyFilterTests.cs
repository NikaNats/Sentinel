using System.Security.Claims;
using System.Text;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Sentinel.AspNetCore.Filters;
using Sentinel.Security.Abstractions.Exceptions;
using Sentinel.Security.Abstractions.Idempotency;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>Direct tests of the idempotency filter: key validation, store states and fail-closed handling.</summary>
public sealed class IdempotencyFilterTests
{
    private readonly ScriptedStore _store = new();

    private IdempotencyFilter Filter => new(_store, NullLogger<IdempotencyFilter>.Instance);

    private static DefaultHttpContext CreateContext(string? key = "8b7d5c0e-2f6a-4d0b-9a59-0d3b6d1c2e4f",
        string? sub = "alice", string? json = "{\"a\":1}", Stream? body = null)
    {
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = "/v1/payments";
        context.Response.Body = new MemoryStream();
        if (key is not null)
        {
            context.Request.Headers["Idempotency-Key"] = key;
        }

        if (sub is not null)
        {
            context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", sub)], "test"));
        }

        if (body is not null)
        {
            context.Request.Body = body;
            context.Request.ContentType = "application/json";
        }
        else if (json is not null)
        {
            var bytes = Encoding.UTF8.GetBytes(json);
            context.Request.Body = new MemoryStream(bytes);
            context.Request.ContentType = "application/json";
            context.Request.ContentLength = bytes.Length;
        }

        return context;
    }

    private async Task<object?> InvokeAsync(HttpContext context, Func<object?>? endpoint = null)
    {
        var invoked = false;
        var result = await Filter.InvokeAsync(EndpointFilterInvocationContext.Create(context), _ =>
        {
            invoked = true;
            return ValueTask.FromResult((endpoint ?? (() => TypedResults.Ok()))());
        });
        EndpointInvoked = invoked;
        return result;
    }

    private bool EndpointInvoked { get; set; }

    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    public async Task MissingKeyIsRejectedBeforeTheStoreIsTouched(string? key)
    {
        var result = await InvokeAsync(CreateContext(key));

        result.Should().BeOfType<ProblemHttpResult>().Which.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        EndpointInvoked.Should().BeFalse();
        _store.Acquisitions.Should().BeEmpty();
    }

    [Theory]
    [InlineData("not-a-guid")]
    [InlineData("12345")]
    public async Task KeyThatIsNotAGuidIsRejected(string key)
    {
        var result = await InvokeAsync(CreateContext(key));

        var problem = result.Should().BeOfType<ProblemHttpResult>().Subject;
        problem.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        problem.ProblemDetails.Type.Should().Be("/errors/invalid-idempotency-key");
        EndpointInvoked.Should().BeFalse();
    }

    [Fact]
    public async Task CallerWithoutSubjectIsUnauthorized()
    {
        var result = await InvokeAsync(CreateContext(sub: null));

        result.Should().BeOfType<UnauthorizedHttpResult>();
        EndpointInvoked.Should().BeFalse();
        _store.Acquisitions.Should().BeEmpty();
    }

    [Fact]
    public async Task AmbiguousDuplicateJsonPropertiesAreRejected()
    {
        var result = await InvokeAsync(CreateContext(json: "{\"amount\":1,\"Amount\":999}"));

        result.Should().BeOfType<BadRequest>();
        EndpointInvoked.Should().BeFalse();
    }

    [Fact]
    public async Task UnbufferedBodyIsAConfigurationErrorNotASilentPass()
    {
        var act = () => InvokeAsync(CreateContext(body: new NonSeekableStream()));

        await act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*RequireIdempotency()*");
        EndpointInvoked.Should().BeFalse();
    }

    [Fact]
    public async Task SameJsonWithDifferentWhitespaceAndPropertyOrderHasTheSameFingerprint()
    {
        await InvokeAsync(CreateContext(json: "{\"items\":[1,{\"b\":2,\"a\":[true,null]}],\"to\":\"bob\"}"));
        await InvokeAsync(CreateContext(json: "{ \"to\": \"bob\", \"items\": [ 1, { \"a\": [ true, null ], \"b\": 2 } ] }"));
        await InvokeAsync(CreateContext(json: "{\"items\":[{\"b\":2,\"a\":[true,null]},1],\"to\":\"bob\"}"));

        _store.Acquisitions.Should().HaveCount(3);
        _store.Acquisitions[0].Key.Should().Be(_store.Acquisitions[1].Key);
        _store.Acquisitions[0].Fingerprint.Should().Be(_store.Acquisitions[1].Fingerprint);
        _store.Acquisitions[2].Fingerprint.Should().NotBe(_store.Acquisitions[0].Fingerprint,
            "array order is significant");
    }

    [Fact]
    public async Task KeysAreScopedToTheCaller()
    {
        await InvokeAsync(CreateContext(sub: "alice"));
        await InvokeAsync(CreateContext(sub: "bob"));

        _store.Acquisitions[0].Key.Should().NotBe(_store.Acquisitions[1].Key);
    }

    [Fact]
    public async Task KeyBoundToAnotherRequestIsAConflict()
    {
        _store.State = IdempotencyAcquireResult.Mismatch;

        var result = await InvokeAsync(CreateContext());

        var problem = result.Should().BeOfType<ProblemHttpResult>().Subject;
        problem.StatusCode.Should().Be(StatusCodes.Status409Conflict);
        problem.ProblemDetails.Type.Should().Be("/errors/idempotency-mismatch");
        EndpointInvoked.Should().BeFalse();
    }

    [Fact]
    public async Task RequestStillRunningIsAConflict()
    {
        _store.State = IdempotencyAcquireResult.InProgress;

        var result = await InvokeAsync(CreateContext());

        result.Should().BeAssignableTo<IStatusCodeHttpResult>().Which.StatusCode.Should()
            .Be(StatusCodes.Status409Conflict);
        EndpointInvoked.Should().BeFalse();
    }

    [Fact]
    public async Task CompletedRequestIsReplayedWithoutRunningTheEndpointAgain()
    {
        _store.State = IdempotencyAcquireResult.Completed;
        _store.Cached = new CachedHttpResponse(StatusCodes.Status201Created, "application/json",
            Encoding.UTF8.GetBytes("{\"id\":7}"));
        var context = CreateContext();

        var result = await InvokeAsync(context);
        await result.Should().BeAssignableTo<IResult>().Subject.ExecuteAsync(context);

        EndpointInvoked.Should().BeFalse();
        context.Response.StatusCode.Should().Be(StatusCodes.Status201Created);
        context.Response.ContentType.Should().Be("application/json");
        Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray()).Should().Be("{\"id\":7}");
    }

    [Fact]
    public async Task CompletedRequestWithoutAStoredResponseFailsClosed()
    {
        _store.State = IdempotencyAcquireResult.Completed;
        _store.Cached = null;

        var result = await InvokeAsync(CreateContext());

        result.Should().BeOfType<ProblemHttpResult>().Which.StatusCode.Should()
            .Be(StatusCodes.Status503ServiceUnavailable);
        EndpointInvoked.Should().BeFalse();
    }

    [Fact]
    public async Task StoreOutageFailsClosedWithoutRunningTheEndpoint()
    {
        _store.AcquireThrows = true;

        var result = await InvokeAsync(CreateContext());

        var problem = result.Should().BeOfType<ProblemHttpResult>().Subject;
        problem.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        problem.ProblemDetails.Type.Should().Be("/errors/idempotency-unavailable");
        EndpointInvoked.Should().BeFalse();
    }

    [Fact]
    public async Task EndpointResultThatIsNotAnIResultReleasesTheKey()
    {
        var result = await InvokeAsync(CreateContext(), () => "plain value");

        result.Should().Be("plain value");
        _store.Released.Should().Be(1);
        _store.Completed.Should().BeEmpty();
    }

    [Fact]
    public async Task EndpointFailureReleasesTheKeySoTheClientCanRetry()
    {
        var act = () => InvokeAsync(CreateContext(), () => throw new TimeoutException("downstream"));

        await act.Should().ThrowAsync<TimeoutException>();
        _store.Released.Should().Be(1);
    }

    [Fact]
    public async Task EndpointFailureIsNotMaskedWhenTheReleaseAlsoFails()
    {
        _store.ReleaseThrows = true;

        var act = () => InvokeAsync(CreateContext(), () => throw new TimeoutException("downstream"));

        await act.Should().ThrowAsync<TimeoutException>();
    }

    [Fact]
    public async Task SuccessfulResponseIsStoredForReplay()
    {
        var context = CreateContext();

        var result = await InvokeAsync(context, () => TypedResults.Text("done", "text/plain"));
        await result.Should().BeAssignableTo<IResult>().Subject.ExecuteAsync(context);

        var stored = _store.Completed.Should().ContainSingle().Subject;
        stored.StatusCode.Should().Be(StatusCodes.Status200OK);
        Encoding.UTF8.GetString(stored.Body).Should().Be("done");
        Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray()).Should().Be("done");
        _store.Released.Should().Be(0);
    }

    [Fact]
    public async Task FailedResponseIsNotStoredAndTheKeyIsReleased()
    {
        var context = CreateContext();

        var result = await InvokeAsync(context, () => TypedResults.StatusCode(StatusCodes.Status422UnprocessableEntity));
        await result.Should().BeAssignableTo<IResult>().Subject.ExecuteAsync(context);

        _store.Completed.Should().BeEmpty();
        _store.Released.Should().Be(1);
        context.Response.StatusCode.Should().Be(StatusCodes.Status422UnprocessableEntity);
    }

    [Fact]
    public async Task ResponseThatCouldNotBeStoredIsReplacedBy503InsteadOfAnUnconfirmedSuccess()
    {
        _store.CompleteThrows = true;
        var context = CreateContext();

        var result = await InvokeAsync(context, () => TypedResults.Text("done", "text/plain"));
        await result.Should().BeAssignableTo<IResult>().Subject.ExecuteAsync(context);

        context.Response.StatusCode.Should().Be(StatusCodes.Status503ServiceUnavailable);
        ((MemoryStream)context.Response.Body).Length.Should().Be(0);
        _store.Released.Should().Be(0, "the outcome is uncertain, so the lease must not be released");
    }

    private sealed class ScriptedStore : IIdempotencyStore
    {
        public IdempotencyAcquireResult State { get; set; } = IdempotencyAcquireResult.Acquired;
        public CachedHttpResponse? Cached { get; set; }
        public bool AcquireThrows { get; set; }
        public bool ReleaseThrows { get; set; }
        public bool CompleteThrows { get; set; }
        public List<IdempotencyLease> Acquisitions { get; } = [];
        public List<CachedHttpResponse> Completed { get; } = [];
        public int Released { get; private set; }

        public Task<(IdempotencyAcquireResult State, CachedHttpResponse? Response)> TryAcquireAsync(
            IdempotencyLease lease, TimeSpan inProgressTtl, CancellationToken cancellationToken = default)
        {
            if (AcquireThrows)
            {
                throw new IdempotencyStoreUnavailableException("store is down");
            }

            Acquisitions.Add(lease);
            return Task.FromResult((State, Cached));
        }

        public Task MarkCompletedAsync(IdempotencyLease lease, CachedHttpResponse response, TimeSpan completedTtl,
            CancellationToken cancellationToken = default)
        {
            if (CompleteThrows)
            {
                throw new IdempotencyStoreUnavailableException("store is down");
            }

            Completed.Add(response);
            return Task.CompletedTask;
        }

        public Task ReleaseAsync(IdempotencyLease lease, CancellationToken cancellationToken = default)
        {
            if (ReleaseThrows)
            {
                throw new IdempotencyStoreUnavailableException("store is down");
            }

            Released++;
            return Task.CompletedTask;
        }
    }

    private sealed class NonSeekableStream : MemoryStream
    {
        public override bool CanSeek => false;
    }
}
