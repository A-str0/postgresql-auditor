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
    public async Task FlatWarningSearchFiltersAllRetainedRowsBeforePagingAndRestoresTheResultPage()
    {
        await WithPageAsync(async (page, store, scope, _) =>
        {
            var now = Timestamp(DateTimeOffset.UtcNow);
            var old = now - TimeSpan.FromHours(2).Ticks * 100;
            await store.SaveBatchAsync(scope, now, [
                Address(0, now, "successful-connection", kind: AuditEventKind.Connection),
                .. Enumerable.Range(1, 50).Select(i => Address(i, now - i, $"recent-{i}")),
                .. Enumerable.Range(51, 51).Select(i => Address(i, now - i, $"match-{i}", "Отчёт%_")),
                Address(102, now - 102, "not-a-literal-match", "Отчётab"),
                Address(103, old, "outside-period", "Отчёт%_"),
                Address(104, now - 104, "different-rule", "Отчёт%_") with { Warnings = [new(AuditRules.WideUpdate, "Другая причина")] },
            ], CancellationToken.None);

            var all = await page("/Warnings");
            Assert.Contains("successful-connection", all);
            Assert.DoesNotContain("match-51", all);
            var first = await page("/Warnings?q=%20%D0%9E%D0%A2%D0%A7%D0%81%D0%A2%25_%20&period=1h&rule=unknown-address");
            Assert.Contains("<form method=\"get\">", first);
            Assert.Contains("name=\"q\"", first);
            foreach (var name in new[] { "period", "rule" })
            {
                Assert.Contains($"<select name=\"{name}\">", first);
            }
            Assert.Contains(">Найти</button>", first);
            Assert.Contains("href=\"/Warnings\">Сбросить", first);
            Assert.Contains("match-51", first);
            Assert.DoesNotContain("not-a-literal-match", first);
            Assert.DoesNotContain("different-rule", first);
            var next = Link(first, ">дальше");
            var context = Query(next);
            Assert.Equal("ОТЧЁТ%_", context["q"]);
            Assert.Equal("1h", context["period"]);
            Assert.Equal(AuditRules.UnknownAddress, context["rule"]);
            Assert.Equal("2", context["p"]);
            Assert.True(context.ContainsKey("until"));
            var second = await page(next);
            Assert.Contains("match-101", second);
            Assert.DoesNotContain("outside-period", second);
            Assert.DoesNotContain(">дальше</a>", second);
            var details = await page(Link(second, ">Открыть событие"));
            var back = Link(details, ">К результатам поиска");
            Assert.StartsWith("/Warnings?", back);
            Assert.Equal(context.OrderBy(pair => pair.Key), Query(back).OrderBy(pair => pair.Key));
            Assert.Contains("match-101", await page(back));
            Assert.DoesNotContain("<td>Подключение</td>", await page("/History"));
            Assert.Contains("<td>Подключение</td>", await page("/History?routine=true"));
            Assert.Contains("<td>Подключение</td>", await page($"/History?id={0:X64}"));
        });
    }

    [Fact]
    public async Task WarningDetailsSelectOneReasonAndDoNotSubstituteMissingOrOutOfScopeEvents()
    {
        await WithPageAsync(async (page, store, scope, state) =>
        {
            const string sessionId = "6b16add0.117";
            var sessionKey = new SessionSnapshot(279, DateTimeOffset.FromUnixTimeSeconds(0x6b16add0),
                "event-role", "demo", null, null, "").HistoryKey(scope)!;
            var now = Timestamp(DateTimeOffset.UtcNow);
            var row = Address(1, now, "event-role", "fixture-object", AuditEventKind.Statement);
            var unverified = Address(2, now, "other-event-role");
            await store.SaveBatchAsync(scope, now, [
                new(row.Event with { SessionId = sessionId, SessionKey = sessionKey },
                    [new(AuditRules.WideUpdate, "Первая причина"), new(AuditRules.WideDelete, "Вторая причина")]),
                unverified with { Event = unverified.Event with { SessionId = sessionId } },
                Address(3, now - TimeSpan.FromDays(31).Ticks * 100, "expired-role")
            ], CancellationToken.None);
            var results = await page("/Warnings?q=fixture-object");
            var links = Links(results, ">Открыть событие");
            Assert.Equal(2, links.Length);
            Assert.All(links, link => Assert.Equal($"{1:X64}", Query(link)["id"]));
            var update = Assert.Single(links, link => Query(link)["warning"] == AuditRules.WideUpdate);
            var delete = Assert.Single(links, link => Query(link)["warning"] == AuditRules.WideDelete);
            var first = await page(update);
            Assert.Contains("Первая причина", first);
            Assert.StartsWith("/History", update);
            Assert.DoesNotContain("Искать в Grafana", first);
            Assert.DoesNotContain("target=\"_blank\"", first);
            Assert.Contains("<td>fixture-object</td>", first);
            Assert.True(first.IndexOf("Первая причина", StringComparison.Ordinal) < first.IndexOf("<td>fixture-object</td>", StringComparison.Ordinal));
            Assert.DoesNotContain("Вторая причина", first);
            Assert.Contains($"href=\"/History?session={sessionKey}\"", first);

            var second = await page(delete);
            Assert.Contains("Вторая причина", second);
            Assert.DoesNotContain("Первая причина", second);
            Assert.Contains("fixture-object", second);
            var unmatched = await page(update.Replace($"{1:X64}", $"{2:X64}") + "&returnUrl=https://example.invalid");
            Assert.Contains("предупреждение недоступно", unmatched);
            Assert.DoesNotContain("other-event-role", unmatched);
            Assert.DoesNotContain("example.invalid", unmatched);
            Assert.StartsWith("/Warnings", Link(unmatched, ">К результатам поиска"));
            Assert.DoesNotContain(">История сеанса</a>", await page($"/History?id={2:X64}"));
            var expired = await page($"/History?id={3:X64}&warning={AuditRules.UnknownAddress}");
            Assert.Contains("предупреждение недоступно", expired);
            Assert.DoesNotContain("expired-role", expired);

            state.PublishLoki(state.Current.Lease!, "unavailable", "синтетический отказ источника");
            var offline = await page(update);
            Assert.Contains("синтетический отказ источника", offline);
            Assert.Contains("Первая причина", offline);
            Assert.True(await state.TryActivateAsync(new("localhost", 5432, "other", "observer", "synthetic"), CancellationToken.None));
            var switched = await page(update);
            Assert.Contains("предупреждение недоступно", switched);
            Assert.DoesNotContain("event-role", switched);
            Assert.StartsWith("/Warnings", Link(switched, ">К результатам поиска"));
        });
    }

    [Fact]
    public async Task SavedWarningLinkBecomesUnavailableAfterPruningAndKeepsItsReturnSearch()
    {
        var clock = new TestClock(DateTimeOffset.UtcNow);
        await WithPageAsync(async (page, store, scope, _) =>
        {
            var now = Timestamp(clock.GetUtcNow());
            await store.SaveBatchAsync(scope, now, Enumerable.Range(1, 51)
                .Select(i => Address(i, now - i, $"retained-{i}", "report")).ToArray(), default);
            var first = await page("/Warnings?q=report&period=1h&rule=unknown-address");
            var next = Link(first, ">дальше");
            var second = await page(next);
            var savedLink = Link(second, ">Открыть событие");
            Assert.Contains("retained-51", await page(savedLink));

            clock.Advance(TimeSpan.FromDays(2));
            await store.PruneAsync(default);

            var detail = await page(savedLink);
            Assert.Contains("предупреждение недоступно", detail);
            Assert.DoesNotContain("retained-51", detail);
            var back = Link(detail, ">К результатам поиска");
            Assert.Equal(Query(next).OrderBy(pair => pair.Key), Query(back).OrderBy(pair => pair.Key));
            Assert.Contains("предупреждений нет", await page(back));
        }, new AuditRetention(1, 1_000), clock);
    }

    private sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset utcNow = now;
        public override DateTimeOffset GetUtcNow() => utcNow;
        public void Advance(TimeSpan duration) => utcNow += duration;
    }

    private static NormalizedAuditRecord Address(int id, long time, string role, string? name = null, AuditEventKind kind = AuditEventKind.LoginFailure) => new(
        new(id.ToString("X64"), time, kind, role, "demo", IPAddress.Parse("192.0.2.17"), null, null, name, null),
        [new(AuditRules.UnknownAddress, "Адрес вне списка")]);

    private static long Timestamp(DateTimeOffset value) => (value.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100;

    private static async Task WithPageAsync(Func<Func<string, Task<string>>, AuditStore, string, ProfileState, Task> test,
        AuditRetention? retention = null, TimeProvider? clock = null)
    {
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
            Assert.True(await state.TryActivateAsync(profile, CancellationToken.None));
            state.PublishLoki(state.Current.Lease!, "available", readSucceeded: true);
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(WarningsModel).Assembly.FullName });
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            var store = new AuditStore(Path.Combine(temp.FullName, "test.db"), retention, clock);
            builder.Services.AddSingleton(options);
            builder.Services.AddSingleton(state);
            builder.Services.AddSingleton(store);
            builder.Services.AddRazorPages();
            await using var app = builder.Build();
            app.MapRazorPages();
            await app.StartAsync();
            using var client = new HttpClient { BaseAddress = new Uri(Assert.Single(app.Urls)) };
            await test(async route => WebUtility.HtmlDecode(await client.GetStringAsync(route)), store, options.Loki!.HistoryKey(profile), state);
        }
        finally { temp.Delete(recursive: true); }
    }

    private static Dictionary<string, Microsoft.Extensions.Primitives.StringValues> Query(string href) => QueryHelpers.ParseQuery(href.Split('?', 2)[1]);

    private static string Link(string html, string marker) => Assert.Single(Links(html, marker));

    private static string[] Links(string html, string marker) => Regex.Matches(html, "<a [^>]+>[^<]*")
        .Select(match => match.Value).Where(link => link.Contains(marker))
        .Select(link => Regex.Match(link, "href=\"([^\"]+)\"").Groups[1].Value).ToArray();
}
