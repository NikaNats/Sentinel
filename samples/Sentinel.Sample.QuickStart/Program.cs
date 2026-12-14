using Sentinel.AspNetCore.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.AddSentinel();
var app = builder.Build();
app.UseSentinel();
app.MapGet("/private", () => "protected");
app.Run();
