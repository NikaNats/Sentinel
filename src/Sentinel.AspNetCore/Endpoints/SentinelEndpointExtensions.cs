using Microsoft.AspNetCore.Routing;
using Sentinel.AspNetCore.Filters;

namespace Sentinel.AspNetCore.Endpoints;

/// <summary>
///     Sentinel Framework Minimal API Extension Methods.
///     Provides clean, AOT-compatible endpoint mapping for consuming applications.
///     The host application controls the routing prefix entirely:
///     app.MapSentinelSecurity("api/v1/identity");
///     // Routes: POST /api/v1/identity/auth/refresh, /auth/logout, etc.
///     Benefits over MVC Controllers:
///     - Zero reflection (AOT-compatible)
///     - Microsecond startup (no route table scan)
///     - Host app controls route prefix
///     - Minimal API filters replace MVC action filters
///     - Typed parameters with automatic validation
/// </summary>
public static class SentinelEndpointExtensions
{
    /// <summary>
    ///     Maps Sentinel Framework Security Endpoints (Auth, SSF, Backchannel Logout) into the host
    ///     application.
    /// </summary>
    /// <param name="routes">The endpoint route builder.</param>
    /// <param name="prefix">The base URL prefix for security routes (e.g., "api/v1/identity"). Default is "v1".</param>
    /// <returns>The route group builder for fluent configuration.</returns>
    public static RouteGroupBuilder MapSentinelSecurity(this IEndpointRouteBuilder routes, string prefix = "v1")
    {
        var group = routes.MapGroup(prefix).WithTags("Sentinel Security API");

        group.MapAuthEndpoints();
        group.MapSsfEndpoints();
        group.MapBackchannelLogoutEndpoints();

        return group;
    }

    /// <summary>
    ///     Maps only the Shared Signals receiver, at <c>{prefix}/ssf/events</c>. Use it instead of
    ///     <see cref="MapSentinelSecurity" /> in a host that does not need the other security endpoints.
    /// </summary>
    /// <param name="routes">The endpoint route builder.</param>
    /// <param name="prefix">The base URL prefix. Default is "v1".</param>
    /// <returns>The route group builder for fluent configuration.</returns>
    public static RouteGroupBuilder MapSentinelSsfReceiver(this IEndpointRouteBuilder routes, string prefix = "v1")
    {
        var group = routes.MapGroup(prefix).WithTags("Sentinel Security API");
        group.MapSsfEndpoints();
        return group;
    }

    /// <summary>
    ///     Maps only the OpenID Connect Back-Channel Logout receiver, at <c>{prefix}/auth/backchannel-logout</c>.
    ///     Register that URL as the back-channel logout URL of the API's client at the identity provider, so that a
    ///     logout or an administrator ending a session revokes it on every replica that shares the Redis state.
    /// </summary>
    /// <param name="routes">The endpoint route builder.</param>
    /// <param name="prefix">The base URL prefix. Default is "v1".</param>
    /// <returns>The route group builder for fluent configuration.</returns>
    public static RouteGroupBuilder MapSentinelBackchannelLogout(this IEndpointRouteBuilder routes, string prefix = "v1")
    {
        var group = routes.MapGroup(prefix).WithTags("Sentinel Security API");
        group.MapBackchannelLogoutEndpoints();
        return group;
    }

    /// <summary>
    ///     Adds Redis-backed idempotency enforcement to the endpoint.
    ///     Requires Idempotency-Key (UUID). Leases last 5 minutes and successful results persist for 24 hours.
    /// </summary>
    public static RouteHandlerBuilder RequireIdempotency(this RouteHandlerBuilder builder)
    {
        // Minimal APIs bind the body before invoking filters. Wrap just this endpoint so the filter
        // can rewind the original payload, including JSON members omitted by the DTO binder.
        builder.Finally(endpoint =>
        {
            var handler = endpoint.RequestDelegate ??
                throw new InvalidOperationException("Idempotent endpoint requires a request delegate.");
            endpoint.RequestDelegate = context =>
            {
                context.Request.EnableBuffering();
                return handler(context);
            };
        });

        return builder.AddEndpointFilter<IdempotencyFilter>();
    }

    /// <summary>
    ///     Adds ACR step-up authorization check requiring acr3 (multi-factor auth).
    ///     Enforces authentication recency (default 5 minutes) per NIST SP 800-63B.
    ///     Returns WWW-Authenticate challenge on step-up required.
    /// </summary>
    public static RouteHandlerBuilder RequireAcrStepUp(this RouteHandlerBuilder builder, string requiredAcr = "acr3",
        TimeSpan? maxAuthAge = null)
        => builder.AddEndpointFilter(new AcrStepUpAuthorizationFilter(requiredAcr, maxAuthAge));
}
