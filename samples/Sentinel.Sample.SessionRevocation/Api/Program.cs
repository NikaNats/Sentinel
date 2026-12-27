using Sentinel.AspNetCore.Endpoints;
using Sentinel.AspNetCore.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.AddSentinel(); // DPoP token validation and revocation state in Redis

var app = builder.Build();
app.UseSentinel();
app.MapGet("/private", () => "protected");
app.MapSentinelBackchannelLogout(); // POST /v1/auth/backchannel-logout, called by Keycloak
app.Run();
