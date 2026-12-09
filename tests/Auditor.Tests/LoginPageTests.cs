using System.Net;
using System.Text.RegularExpressions;
using Auditor;
using Auditor.Pages;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

public sealed class LoginPageTests : IAsyncLifetime
{
    private WebApplication app = null!;
    private HttpClient client = null!;
    private AuditStore store = null!;
    private readonly string passwordFile = Path.Combine(Path.GetTempPath(), $"panel-{Guid.NewGuid():N}.txt");
    private readonly string storeFile = Path.Combine(Path.GetTempPath(), $"panel-store-{Guid.NewGuid():N}.db");

    public async Task InitializeAsync()
    {
        await File.WriteAllTextAsync(passwordFile, "panel-secret-1\n");
        var options = new AuditorOptions(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auditor:Panel:User"] = "admin",
            ["Auditor:Panel:PasswordFile"] = passwordFile
        }).Build());
        var state = new ProfileState((_, _) => Task.CompletedTask);
        store = new AuditStore(storeFile);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(LoginModel).Assembly.FullName });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(state);
        builder.Services.AddSingleton(store);
        builder.Services.AddRazorPages();
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o => o.LoginPath = "/Login");
        builder.Services.AddAuthorization();
        app = builder.Build();
        app.MapRazorPages().RequireAuthorization();
        await app.StartAsync();
        client = new HttpClient(new HttpClientHandler { CookieContainer = new(), AllowAutoRedirect = false })
        { BaseAddress = new Uri(Assert.Single(app.Urls)) };
    }

    public async Task DisposeAsync()
    {
        client.Dispose();
        await app.DisposeAsync();
        File.Delete(passwordFile);
        File.Delete(storeFile);
    }

    [Fact]
    public async Task AnonymousRequestsAreRedirectedToLogin()
    {
        using var response = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("/Login", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task WrongCredentialsAreRejectedWithoutDetails()
    {
        var rejected = await PostLoginAsync("admin", "wrong");
        Assert.Contains("неверный логин или пароль", rejected);
        Assert.DoesNotContain("panel-secret-1", rejected);
        using var response = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    [Fact]
    public async Task CorrectLoginGrantsAccessToPages()
    {
        await PostLoginAsync("admin", "panel-secret-1");
        using var response = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        Assert.Contains("Обзор", page);
        Assert.Contains("выйти", page);
    }

    private async Task<string> PostLoginAsync(string login, string password)
    {
        var form = await client.GetStringAsync("/Login");
        var token = WebUtility.HtmlDecode(Regex.Match(form,
            "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Login"] = login, ["password"] = password, ["__RequestVerificationToken"] = token
        });
        using var response = await client.PostAsync("/Login", content);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }
}
