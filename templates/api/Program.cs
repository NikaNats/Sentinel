using Sentinel.AspNetCore.Extensions;

var builder = WebApplication.CreateBuilder(args);
if (builder.Environment.IsEnvironment("Testing"))
{
    builder.Configuration.AddJsonFile("/api/settings.json", optional: false, reloadOnChange: false);
}
if (builder.Configuration["Sentinel:Authority"] == "https://issuer.example/realms/demo")
{
    throw new InvalidOperationException("Set Sentinel__Authority to the exact HTTPS issuer from discovery before running the template.");
}
builder.AddSentinel();
var app = builder.Build();
app.UseSentinel();
app.MapGet("/private", () => "protected");
app.Run();
