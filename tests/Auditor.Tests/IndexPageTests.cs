using System.Net;
using System.Text.RegularExpressions;
using Auditor;
using Auditor.Pages;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

public sealed class IndexPageTests
{
    [Fact]
    public async Task SuspiciousSqlChartCountsEventsWithWarningsOnceInSelectedPeriod()
    {
        using var temp = new TemporaryStore();
        var options = new AuditorOptions(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auditor:Loki:Url"] = "http://localhost/",
            ["Auditor:Loki:Source"] = "synthetic",
            ["Auditor:Loki:PostgresHost"] = "localhost",
            ["Auditor:TrustedAddresses"] = "127.0.0.1"
        }).Build());
        var profile = new ConnectionProfile("localhost", 5432, "demo", "observer", "synthetic");
        var state = new ProfileState((_, _) => Task.CompletedTask);
        var ct = CancellationToken.None;
        Assert.True(await state.TryActivateAsync(profile, ct));
        state.PublishLoki(state.Current.Lease!, "available", readSucceeded: true);
        var rules = new AuditRules(options.TrustedAddresses);
        var now = DateTimeOffset.UtcNow;
        var recent = Ns(now.AddMinutes(-2));
        var older = Ns(now.AddHours(-2));
        NormalizedAuditRecord Event(int id, long timestamp, AuditEventKind kind, string? sql = null, string? command = null)
        {
            var client = IPAddress.Parse("192.0.2.17");
            var identity = id.ToString("X64");
            var warnings = rules.Evaluate(new(identity, timestamp, kind, "observer", "demo", client, null, command, null, sql)).Warnings;
            return new(new(identity, timestamp, kind, "observer", "demo", client, null, command, null, null), warnings);
        }
        var multiRule = Event(1, recent, AuditEventKind.Statement, "DROP ROLE synthetic", "DROP ROLE");
        Assert.Equal(new[] { AuditRules.DropOrTruncate, AuditRules.RoleOrPrivilegeChange }, multiRule.Warnings.Select(w => w.Rule));
        var failedLogin = Event(2, recent, AuditEventKind.LoginFailure);
        Assert.Equal(AuditRules.UnknownAddress, Assert.Single(failedLogin.Warnings).Rule);
        await temp.Store.SaveBatchAsync(options.Loki!.HistoryKey(profile), Ns(now), [multiRule, failedLogin,
            Event(3, recent, AuditEventKind.Statement, "UPDATE x SET id=1 WHERE id=0", "UPDATE"),
            Event(4, older, AuditEventKind.Statement, "DELETE FROM x", "DELETE")], ct);

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(IndexModel).Assembly.FullName });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(state);
        builder.Services.AddSingleton(temp.Store);
        builder.Services.AddRazorPages();
        await using var app = builder.Build();
        app.MapRazorPages();
        await app.StartAsync(ct);
        using var client = new HttpClient { BaseAddress = new Uri(Assert.Single(app.Urls)) };

        foreach (var (range, count, bars) in new[] { ("1h", 1, 1), ("6h", 2, 2) })
        {
            var html = WebUtility.HtmlDecode(await client.GetStringAsync($"/?range={range}", ct));
            var chart = Assert.Single(Regex.Matches(html, "<figure[^>]*>.*?</figure>", RegexOptions.Singleline),
                figure => figure.Value.Contains("Подозрительные SQL-события")).Value;
            Assert.Contains($"data-count=\"{count}\"", chart);
            Assert.Contains("role=\"img\"", chart);
            Assert.Equal(bars, Regex.Matches(chart, "<rect ").Count);
            Assert.Contains("<th scope=\"col\">Подозрительные SQL-события</th>", html);
        }
    }

    private static long Ns(DateTimeOffset time) => (time.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100;

    private sealed class TemporaryStore : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("auditor-index-page-");
        public AuditStore Store => field ??= new(Path.Combine(directory.FullName, "test.db"));
        public void Dispose() => directory.Delete(recursive: true);
    }
}
