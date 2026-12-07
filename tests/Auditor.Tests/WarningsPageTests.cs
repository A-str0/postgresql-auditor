using System.Net;
using System.Text.RegularExpressions;
using Auditor;
using Auditor.Pages;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

public sealed class WarningsPageTests
{
    [Fact]
    public async Task NativeWarningSearchPreservesPeriodRuleAndListPageThroughEvidenceLinks()
    {
        var ct = CancellationToken.None;
        var temp = Directory.CreateTempSubdirectory("auditor-warnings-page-");
        try
        {
            var options = new AuditorOptions(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Auditor:Loki:Url"] = "http://localhost/",
                ["Auditor:Loki:Source"] = "synthetic",
                ["Auditor:Loki:PostgresHost"] = "localhost",
                ["Auditor:TrustedAddresses"] = "127.0.0.1"
            }).Build());
            var state = new ProfileState((_, _) => Task.CompletedTask);
            var profile = new ConnectionProfile("localhost", 5432, "demo", "observer", "synthetic");
            Assert.True(await state.TryActivateAsync(profile, ct));
            state.PublishLoki(state.Current.Lease!, "available", readSucceeded: true);
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(WarningsModel).Assembly.FullName });
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            var store = new AuditStore(Path.Combine(temp.FullName, "test.db"));
            builder.Services.AddSingleton(options);
            builder.Services.AddSingleton(state);
            builder.Services.AddSingleton(store);
            builder.Services.AddSingleton(new AuditRules(options.TrustedAddresses));
            builder.Services.AddRazorPages();
            await using var app = builder.Build();
            app.MapRazorPages();
            var now = DateTimeOffset.UtcNow;
            var time = (now.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100;
            NormalizedAuditRecord Address(int id, string? role, AuditEventKind kind, string name = "объект%_") => new(
                new(id.ToString("X64"), time - 100 * id, kind, role, "demo", IPAddress.Parse("192.0.2.17"), null, null, name, null),
                [new(AuditRules.UnknownAddress, "Адрес вне списка")]);
            await store.SaveBatchAsync(options.Loki!.HistoryKey(profile), time, [
                Address(0, "filter-out-0", AuditEventKind.Connection),
                .. Enumerable.Range(1, 50).Select(i => Address(i, $"role-{i}", AuditEventKind.LoginFailure)),
                .. Enumerable.Range(51, 51).Select(i => Address(i, null, AuditEventKind.LoginFailure)),
                .. Enumerable.Range(102, 51).Select(i => Address(i, $"filter-out-{i}", AuditEventKind.Connection)),
                Address(153, null, AuditEventKind.Connection), Address(154, "not-a-literal-match", AuditEventKind.LoginFailure, "объектab"),
            ], ct);
            await app.StartAsync(ct);
            using var client = new HttpClient { BaseAddress = new Uri(Assert.Single(app.Urls)) };

            async Task<string> Get(string route) => WebUtility.HtmlDecode(await client.GetStringAsync(route, ct));
            var first = await Get("/Warnings?q=%20%D0%9E%D0%91%D0%AA%D0%95%D0%9A%D0%A2%25_%20&period=1h&rule=unknown-address&view=focus");
            Assert.Matches("<form[^>]+method=\"get\"[^>]+role=\"search\"", first);
            Assert.Contains("<label for=\"q\">Поиск</label>", first);
            Assert.Contains("<input id=\"q\" name=\"q\" type=\"search\"", first);
            foreach (var name in new[] { "period", "rule", "view" })
            {
                Assert.Contains($"<label for=\"{name}\">", first);
                Assert.Contains($"<select id=\"{name}\" name=\"{name}\">", first);
            }
            Assert.Matches("href=\"/Warnings\">Сбросить", first);
            Assert.DoesNotContain("filter-out-", first);
            var groupPage2 = Link(first, "rel=\"next\"");
            var context = Query(groupPage2);
            Assert.Equal("ОБЪЕКТ%_", context["q"]);
            Assert.Equal("1h", context["period"]);
            Assert.Equal("unknown-address", context["rule"]);
            Assert.Equal("focus", context["view"]);
            Assert.True(context.ContainsKey("until"));
            var second = await Get(groupPage2);
            Assert.Contains("Срабатываний: <strong>51</strong>", second);
            var evidenceLink = Link(second, "class=\"warning-evidence\"");
            var evidenceQuery = Query(evidenceLink);
            Assert.Equal("2", evidenceQuery["returnPage"]);
            Assert.False(evidenceQuery.ContainsKey("groupRole"));
            var evidence = await Get(evidenceLink);
            Assert.DoesNotContain("Неверная ссылка", evidence);
            Assert.Contains("Ошибка входа", evidence);
            Assert.DoesNotContain("· Подключение", evidence);
            var evidencePage2 = Link(evidence, "rel=\"next\"");
            Assert.Equal(context["until"], Query(evidencePage2)["until"]);
            var lastEvidence = await Get(evidencePage2);
            Assert.Matches("href=\"/History\\?id=[0-9A-F]{64}\"", lastEvidence);
            Assert.Equal(groupPage2, Link(lastEvidence, ">К списку групп"));

            var all = await Get("/Warnings?rule=unknown-address&view=all");
            Assert.Contains("filter-out-", all);
            Assert.Contains("Последнее событие: Подключение", all);
            var legacy = await Get("/Warnings?evidence=true&rule=unknown-address&client=192.0.2.17&p=2");
            Assert.Contains("· Подключение", legacy);
            var overview = await Get("/");
            Assert.Contains("href=\"/Warnings?view=all\"", overview);
            Assert.DoesNotContain("filter-out-", overview);
            Assert.Contains("Ошибка входа · role-1", overview);
            var history = await Get("/History");
            Assert.DoesNotContain("<td>Подключение</td>", history);
            Assert.Contains("<td>Ошибка входа</td>", history);
            Assert.Contains("<td>Подключение</td>", await Get("/History?routine=true"));
            Assert.Contains("<td>Подключение</td>", await Get($"/History?id={153:X64}"));
        }
        finally { temp.Delete(recursive: true); }
    }

    private static Dictionary<string, Microsoft.Extensions.Primitives.StringValues> Query(string href) => QueryHelpers.ParseQuery(href.Split('?', 2)[1]);

    private static string Link(string html, string marker)
    {
        var anchor = Assert.Single(Regex.Matches(html, "<a [^>]+>[^<]*").Select(match => match.Value), link => link.Contains(marker));
        return WebUtility.HtmlDecode(Regex.Match(anchor, "href=\"([^\"]+)\"").Groups[1].Value);
    }
}
