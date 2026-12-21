using System.Security.Claims;
using FluentAssertions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Tokens;
using Sentinel.AspNetCore.Authentication;

namespace Sentinel.Tests.Unit.Unit;

/// <summary>Direct tests of the JwtBearer event handlers for inputs the pipeline tests do not produce.</summary>
public sealed class SentinelJwtBearerEventsTests
{
    private static readonly AuthenticationScheme Scheme =
        new(JwtBearerDefaults.AuthenticationScheme, null, typeof(JwtBearerHandler));

    [Fact]
    public async Task TokenThatIsNotAJsonWebTokenIsRejected()
    {
        var context = new TokenValidatedContext(new DefaultHttpContext(), Scheme, new JwtBearerOptions())
        {
            SecurityToken = new UnsupportedToken(),
            Principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u")], "test"))
        };

        await SentinelJwtBearerEvents.Create().OnTokenValidated(context);

        context.Result.Should().NotBeNull();
        context.Result!.Failure.Should().BeOfType<SecurityTokenException>()
            .Which.Message.Should().Be("Unsupported security token.");
    }

    [Fact]
    public async Task ExpiredTokenChallengeSaysSoWithoutLeakingValidatorText()
    {
        var http = new DefaultHttpContext();
        http.Response.Body = new MemoryStream();
        var context = new JwtBearerChallengeContext(http, Scheme, new JwtBearerOptions(), new AuthenticationProperties())
        {
            AuthenticateFailure = new SecurityTokenExpiredException("IDX10223: Lifetime validation failed. kid=secret")
        };

        await SentinelJwtBearerEvents.OnChallengeAsync(context, "DPoP");

        http.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        http.Response.Headers.WWWAuthenticate.ToString().Should().StartWith("DPoP error=\"invalid_token\"");
        http.Response.Body.Seek(0, SeekOrigin.Begin);
        var body = await new StreamReader(http.Response.Body).ReadToEndAsync(TestContext.Current.CancellationToken);
        body.Should().Contain("The access token has expired").And.NotContain("IDX10223").And.NotContain("secret");
    }

    [Theory]
    [InlineData("")]
    [InlineData("Basic dXNlcjpwYXNz")]
    [InlineData("Bearer ")]
    [InlineData("Bearer not-a-jwt")]
    [InlineData("DPoP eyJhbGciOiJFUzI1NiIsImtpZCI6ImtleS0xIn0.e30.c2ln")]
    [InlineData("Bearer eyJhbGciOiJFUzI1NiJ9.e30.c2ln")]
    public async Task UnknownSigningKeyIsRecordedWhateverTheAuthorizationHeaderLooksLike(string authorization)
    {
        var http = new DefaultHttpContext();
        http.Request.Headers.Authorization = authorization;
        var context = new AuthenticationFailedContext(http, Scheme, new JwtBearerOptions())
        {
            Exception = new SecurityTokenSignatureKeyNotFoundException("IDX10503")
        };

        var act = () => SentinelJwtBearerEvents.Create().OnAuthenticationFailed(context);

        await act.Should().NotThrowAsync();
        context.Result.Should().BeNull("telemetry must not change the authentication outcome");
    }

    [Fact]
    public async Task OtherAuthenticationFailuresAreIgnoredByTheKidTelemetry()
    {
        var context = new AuthenticationFailedContext(new DefaultHttpContext(), Scheme, new JwtBearerOptions())
        {
            Exception = new SecurityTokenInvalidAudienceException("IDX10214")
        };

        await SentinelJwtBearerEvents.Create().OnAuthenticationFailed(context);

        context.Result.Should().BeNull();
    }

    private sealed class UnsupportedToken : SecurityToken
    {
        public override string Id => "id";
        public override string Issuer => "issuer";
        public override SecurityKey SecurityKey => null!;
        public override SecurityKey SigningKey { get; set; } = null!;
        public override DateTime ValidFrom => DateTime.MinValue;
        public override DateTime ValidTo => DateTime.MaxValue;
    }
}
