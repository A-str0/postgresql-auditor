using Auditor;
using Microsoft.AspNetCore.Authentication.Cookies;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration["AllowedHosts"] ??= "localhost;127.0.0.1;[::1]";
builder.Services.AddRazorPages();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
{
    options.LoginPath = "/Login";
    options.AccessDeniedPath = "/Login";
    options.Cookie.Name = "auditor_auth";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
    options.ExpireTimeSpan = TimeSpan.FromHours(12);
    options.SlidingExpiration = true;
});
builder.Services.AddAuthorization();
builder.Services.AddSingleton<AuditorOptions>();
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
    context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'";
    await next(context);
});
app.UseAuthentication();
app.UseAuthorization();
app.UseStaticFiles();
var pages = app.MapRazorPages();
if (app.Services.GetRequiredService<AuditorOptions>().PanelConfigured) pages.RequireAuthorization();
app.MapGet("/health/sources", (ProfileState state) =>
{
    var view = state.Current;
    return new { postgres = view.Postgres, loki = view.Loki, postgresCoverage = view.Snapshot?.Coverage };
});
app.Run();
