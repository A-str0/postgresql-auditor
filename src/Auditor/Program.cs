using Auditor;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration["AllowedHosts"] ??= "localhost;127.0.0.1;[::1]";
builder.Services.AddRazorPages();
builder.Services.AddSingleton<AuditorOptions>();
builder.Services.AddSingleton(s => new AuditRules(s.GetRequiredService<AuditorOptions>().TrustedAddresses));
builder.Services.AddSingleton(s =>
{
    var options = s.GetRequiredService<AuditorOptions>();
    return new AuditStore(options.StorePath, options.Retention);
});
builder.Services.AddSingleton(s => new PostgresSource(s.GetRequiredService<AuditorOptions>().SslMode));
builder.Services.AddSingleton(s => new ProfileState(s.GetRequiredService<PostgresSource>().ProbeAsync));
builder.Services.AddHostedService<PostgresMonitor>();
builder.Services.AddHostedService<LokiMonitor>();
var app = builder.Build();
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'";
    await next(context);
});
app.UseStaticFiles();
app.MapRazorPages();
app.MapGet("/health/sources", (ProfileState state) =>
{
    var view = state.Current;
    return new { postgres = view.Postgres, loki = view.Loki, postgresCoverage = view.Snapshot?.Coverage };
});
app.Run();
