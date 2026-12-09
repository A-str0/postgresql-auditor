using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Auditor;
using Auditor.Pages;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

public sealed class SettingsModelTests
{
    private static readonly ConnectionProfile Profile = new("pg.example.internal", 5432, "demo", "observer", "hunter2-demo");

    [Fact]
    public void ConnectionFailuresAreClassifiedSeparatelyWithoutSecrets()
    {
        (Exception Failure, string[] Expected)[] cases =
        [
            (new SuperuserObserverException("Use a non-superuser observer account."), new[] { "роль не должна быть SUPERUSER" }),
            (new PostgresException("password authentication failed for user \"observer\"", "FATAL", "FATAL", "28P01"),
                new[] { "неверная роль или пароль" }),
            (new PostgresException("no pg_hba.conf entry for host", "FATAL", "FATAL", "28000"), new[] { "роль не существует или запрещена pg_hba.conf" }),
            (new PostgresException("database \"other\" does not exist", "FATAL", "FATAL", "3D000"), new[] { "сервер отклонил подключение" }),
            (new NpgsqlException("Failed to connect", new SocketException()), new[] { "сервер недоступен" }),
            (new TimeoutException(), new[] { "сервер недоступен" }),
        ];
        foreach (var (failure, expected) in cases)
        {
            var message = SettingsModel.ClassifyFailure(failure, Profile);
            foreach (var fragment in expected) Assert.Contains(fragment, message);
            Assert.DoesNotContain(Profile.Password, message);
            Assert.DoesNotContain("Password=", message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task SettingsFormDistinguishesInvalidFieldsFromUnreachableServer()
    {
        var options = new AuditorOptions(new ConfigurationBuilder().Build());
        var state = new ProfileState((_, _) => Task.CompletedTask);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(SettingsModel).Assembly.FullName });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(state);
        builder.Services.AddSingleton(new PostgresSource(Npgsql.SslMode.Disable));
        builder.Services.AddRazorPages();
        await using var app = builder.Build();
        app.MapRazorPages();
        await app.StartAsync();
        using var client = new HttpClient(new HttpClientHandler { CookieContainer = new() })
        { BaseAddress = new Uri(Assert.Single(app.Urls)) };

        async Task<string> PostAsync(string host, int port, string role, string password)
        {
            var form = await client.GetStringAsync("/Settings");
            var token = WebUtility.HtmlDecode(Regex.Match(form,
                "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value);
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["Host"] = host, ["Port"] = port.ToString(), ["Database"] = "demo", ["UserName"] = role,
                ["password"] = password, ["__RequestVerificationToken"] = token
            });
            using var response = await client.PostAsync("/Settings", content);
            return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        }

        var invalid = await PostAsync("", 5432, "observer", "hunter2-demo");
        Assert.Contains("заполните все поля", invalid);
        // A refused local connection is reported as an unreachable server, without echoing the password.
        var refused = await PostAsync("127.0.0.1", 1, "observer", "hunter2-demo");
        Assert.Contains("сервер недоступен", refused);
        Assert.DoesNotContain("hunter2-demo", refused);
        Assert.Equal("notConfigured", state.Current.Postgres.Status);
    }
}
