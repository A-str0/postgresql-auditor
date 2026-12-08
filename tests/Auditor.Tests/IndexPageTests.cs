using System.Net;
using System.Text.RegularExpressions;
using Auditor;
using Auditor.Pages;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;

public sealed class IndexPageTests
{
    [Fact]
    public async Task OverviewAndSqlTrendHaveSeparateRoutesAndOnlyCountWarnedSqlOnce()
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var ct = CancellationToken.None;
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

        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var overview = await page("/");
            var navigation = Regex.Match(overview, "aria-label=\"Основные разделы\">(.*?)</nav>", RegexOptions.Singleline).Groups[1].Value;
            Assert.Equal(new[] { "Обзор", "Предупреждения", "Активность", "Доступы" },
                Regex.Matches(navigation, "<a[^>]*>([^<]+)</a>").Select(link => link.Groups[1].Value));
            Assert.DoesNotContain("<figure", overview);
            Assert.DoesNotContain("Топ DDL/DML", overview);
            Assert.DoesNotContain("Недавние предупреждения", overview);
            Assert.Contains("href=\"/Settings\"", overview);
            Assert.Contains("href=\"/WarningTrend\"", await page("/Warnings"));

            foreach (var (range, count, bars) in new[] { ("1h", 1, 1), ("6h", 2, 2) })
            {
                var html = await page($"/WarningTrend?range={range}");
                var chart = Assert.Single(Regex.Matches(html, "<figure[^>]*>.*?</figure>", RegexOptions.Singleline),
                    figure => figure.Value.Contains("Подозрительные SQL-события")).Value;
                Assert.Contains($"data-count=\"{count}\"", chart);
                Assert.Contains("role=\"img\"", chart);
                Assert.Equal(bars, Regex.Matches(chart, "<rect ").Count);
                Assert.Contains("<th scope=\"col\">Подозрительные SQL-события</th>", html);
            }
        });
    }

    [Fact]
    public async Task DdlRankingLinksFilterExactRoleClassAndHalfOpenBoundsAcrossPages()
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var scope = options.Loki!.HistoryKey(profile);
        var now = Ns(DateTimeOffset.UtcNow);
        const string role = "DDL & Case%";
        NormalizedAuditRecord Row(int id, long time, string name, string roleName = role, string kind = "DDL",
            string database = "demo", AuditEventKind eventKind = AuditEventKind.Statement) =>
            new(new(id.ToString("X64"), time, eventKind, roleName, database, null, null, null, name, null)
                { PgAuditClass = kind }, []);
        await temp.Store.SaveBatchAsync(scope, now, [
            .. Enumerable.Range(1, 50).Select(i => Row(i, now - i, $"rank-{i}")),
            Row(51, now - 51, "write-only", kind: "WRITE"),
            Row(52, now - 52, "read-excluded", kind: "READ"),
            Row(53, now - 53, "case-excluded", role.ToLowerInvariant()),
            Row(54, now - 54, "db-excluded", database: "other"),
            Row(55, now - 55, "kind-excluded", eventKind: AuditEventKind.LoginFailure)
        ], default);
        await temp.Store.SaveBatchAsync("elsewhere", now, [Row(56, now - 56, "scope-excluded")], default);
        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var ranking = await page("/DdlRanking");
            var links = RankingLinks(ranking).Where(link => Query(link)["role"] == role).ToArray();
            var combined = Assert.Single(links, link => Query(link)["class"] == "ddl-dml");
            Assert.Contains(">51<", ranking);
            Assert.Contains(">50<", ranking);
            Assert.Contains(">1<", ranking);
            Assert.Equal(new[] { "DDL", "WRITE", "ddl-dml" }.Order(), links.Select(link => Query(link)["class"].ToString()).Order());
            var context = Query(combined);
            Assert.Equal(scope, Assert.Single(context["historyScope"]));
            var start = long.Parse(context["startNs"].ToString());
            var end = long.Parse(context["endNs"].ToString());
            await temp.Store.SaveBatchAsync(scope, end, [Row(57, start, "start-included"), Row(58, start - 1, "before-excluded"),
                Row(59, end, "end-excluded")], default);
            var first = await page(combined);
            Assert.Contains("rank-1", first);
            var next = Assert.Single(Regex.Matches(first, "<a [^>]+rel=\"next\"[^>]*>")).Value;
            var href = Regex.Match(next, "href=\"([^\"]+)\"").Groups[1].Value;
            Assert.Equal("2", Query(href)["p"]);
            foreach (var (key, value) in context) Assert.Equal(value, Query(href)[key]);
            var second = await page(href);
            Assert.Contains("write-only", second);
            Assert.Contains("start-included", second);
            Assert.DoesNotContain("excluded", first + second);
            var previous = Assert.Single(Regex.Matches(second, "<a [^>]+rel=\"prev\"[^>]*>")).Value;
            var previousQuery = Query(Regex.Match(previous, "href=\"([^\"]+)\"").Groups[1].Value);
            Assert.Equal("1", previousQuery["p"]);
            foreach (var (key, value) in context) Assert.Equal(value, previousQuery[key]);
            var writes = await page(Assert.Single(links, link => Query(link)["class"] == "WRITE"));
            Assert.Contains("write-only", writes);
            Assert.DoesNotContain("rank-1", writes);
        });
    }

    [Fact]
    public async Task DdlRankingLinkRejectsAnotherDatabaseOnTheSameHostAndPort()
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var loki = options.Loki!;
        var nextProfile = new ConnectionProfile(profile.Host, profile.Port, "other", profile.User, profile.Password);
        var now = Ns(DateTimeOffset.UtcNow);
        NormalizedAuditRecord Row(int id, string database, string name) => new(new(id.ToString("X64"), now - 1,
            AuditEventKind.Statement, "observer", database, null, null, null, name, null) { PgAuditClass = "DDL" }, []);
        await temp.Store.SaveBatchAsync(loki.HistoryKey(profile), now, [Row(1, profile.Database, "original-database-event")], default);
        await temp.Store.SaveBatchAsync(loki.HistoryKey(nextProfile), now, [Row(2, nextProfile.Database, "other-database-event")], default);

        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var oldLink = Assert.Single(RankingLinks(await page("/DdlRanking")), link => Query(link)["class"] == "DDL");
            Assert.Contains("original-database-event", await page(oldLink));
            Assert.True(loki.Matches(nextProfile));
            Assert.True(await state.TryActivateAsync(nextProfile, default));
            var stale = await page(oldLink);
            Assert.DoesNotContain("other-database-event", stale);
            Assert.DoesNotContain("original-database-event", stale);
            Assert.Contains("Ссылка из рейтинга не соответствует активной истории Loki", stale);
            var newLink = Assert.Single(RankingLinks(await page("/DdlRanking")), link => Query(link)["class"] == "DDL");
            Assert.NotEqual(Query(oldLink)["historyScope"], Query(newLink)["historyScope"]);
            Assert.Contains("other-database-event", await page(newLink));
        });
    }

    [Fact]
    public async Task DdlHistoryRejectsIncompleteOrConflictingContextWithoutShowingUnfilteredRecords()
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var scope = options.Loki!.HistoryKey(profile);
        var now = Ns(DateTimeOffset.UtcNow);
        var id = 1.ToString("X64");
        var row = new AuditEvent(id, now - 1, AuditEventKind.Statement, "observer", profile.Database, null, null,
            null, "test-ddl-event", null) { PgAuditClass = "DDL" };
        await temp.Store.SaveBatchAsync(scope, now, [new(row, [])], default);

        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            Assert.Contains("test-ddl-event", await page("/History"));
            var link = Assert.Single(RankingLinks(await page("/DdlRanking")), candidate => Query(candidate)["class"] == "DDL");
            var legacyLink = QueryHelpers.AddQueryString("/History", Query(link).Where(pair => pair.Key != "historyScope"));
            foreach (var invalidScope in new[] { legacyLink, legacyLink + "&historyScope=bogus", link + "&historyScope=" + scope,
                "/History?role=observer" })
            {
                var html = await page(invalidScope);
                Assert.Contains("Ссылка из рейтинга не соответствует активной истории Loki", html);
                Assert.DoesNotContain("test-ddl-event", html);
            }
            foreach (var invalidFilter in new[] { $"/History?historyScope={scope}", link + "&id=" + id, link + "&class=WRITE" })
            {
                var html = await page(invalidFilter);
                Assert.Contains("Некорректный фильтр DDL/DML", html);
                Assert.DoesNotContain("test-ddl-event", html);
            }
        });
    }

    [Fact]
    public async Task PrivilegesStartsWithSummaryAndLinksToTheExactTableAndRole()
    {
        using var temp = new TemporaryStore();
        var (options, state, _) = await ActivateAsync();
        RoleSnapshot observer = new(7, "observer", false, true, false, false, true, false, false, -1);
        var admin = observer with { Oid = 9, Name = "catalog-admin", Superuser = true };
        AuditedObject table = new(17, AuditedObjectKind.Table, "public", "sensitive-records", 9, false, [new(7, 9, "SELECT", false)]);
        var lease = state.Current.Lease!;
        state.PublishPostgres(lease, new([], new(true), DateTimeOffset.UtcNow)
        {
            Privileges = new([observer, admin], [], [table], [])
        });
        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var overview = await page("/Privileges");
            Assert.True(overview.IndexOf("id=\"sensitive\"", StringComparison.Ordinal) < overview.IndexOf("Перейти к разделу", StringComparison.Ordinal));
            Assert.Contains("SUPERUSER в кластере:</strong> catalog-admin", overview);
            Assert.DoesNotContain("Права и источники</th>", overview);
            var tableLink = Assert.Single(Regex.Matches(overview, "href=\"([^\"]+)\">public.sensitive-records</a>"));
            var selectedTable = await page(tableLink.Groups[1].Value);
            Assert.Contains("Права и источники</th>", selectedTable);
            Assert.Contains("<strong>SELECT</strong>: напрямую", selectedTable);
            Assert.Contains("href=\"/Privileges?role=7#object-acl\">observer</a>", selectedTable);
            var selectedRole = await page("/Privileges?role=7#object-acl");
            Assert.Contains("Права роли observer и их источники", selectedRole);
            Assert.Contains("напрямую", selectedRole);
            foreach (var invalid in new[] { "444", "bad" })
            {
                var invalidRole = await page($"/Privileges?role={invalid}#object-acl");
                Assert.Contains("Указанная роль не найдена", invalidRole);
                Assert.DoesNotContain("Права роли observer и их источники", invalidRole);
            }
            Assert.Contains("Указанная таблица не настроена", await page("/Privileges?schema=public&table=SENSITIVE-RECORDS"));
            state.PublishPostgres(lease, null);
            var stale = await page("/Privileges?role=7");
            Assert.Contains("Снимок устарел", stale);
            Assert.Contains("Права роли observer и их источники", stale);
        });
    }

    [Theory]
    [InlineData("/WarningTrend", "Нет сохранённых SQL-событий", "data-count=\"1\"")]
    [InlineData("/DdlRanking", "Нет подходящих сохранённых записей", "class=ddl-dml")]
    public async Task AnalyticsDistinguishEmptyUnconfirmedUnavailableAndStoreFailure(string route, string empty, string saved)
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var scope = options.Loki!.HistoryKey(profile);
        var cursor = DateTimeOffset.UtcNow;
        var now = Ns(cursor);
        await WithPagesAsync(options, new ProfileState((_, _) => Task.CompletedTask), temp.Store, async page =>
            Assert.Contains("Нет активного профиля", await page(route)));
        await WithPagesAsync(options, state, new AuditStore(Path.GetTempPath()), async page =>
        {
            var broken = await page(route);
            Assert.Contains("Локальное хранилище недоступно", broken);
            Assert.DoesNotContain(empty, broken);
        });
        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var unconfirmed = await page(route);
            Assert.Contains("История ещё не подтверждена", unconfirmed);
            Assert.DoesNotContain("Позиция чтения Loki:", unconfirmed);
            await temp.Store.SaveBatchAsync(scope, now, [], default);
            var freshButEmpty = await page($"{route}?range=24h");
            Assert.Contains(empty, freshButEmpty);
            Assert.Contains($"Позиция чтения Loki: <time datetime=\"{cursor:O}\">", freshButEmpty);
            Assert.Contains("Ноль сохранённых записей не доказывает отсутствие активности.", freshButEmpty);
            Assert.Contains("Позиция чтения Loki не гарантирует полноту данных за выбранный период.", freshButEmpty);
            var record = new AuditEvent(1.ToString("X64"), now - 1, AuditEventKind.Statement, "observer", "demo", null,
                null, null, null, null) { PgAuditClass = "DDL" };
            await temp.Store.SaveBatchAsync(scope, now, [new(record, [new(AuditRules.DropOrTruncate, "test warning")])], default);
            state.PublishLoki(state.Current.Lease!, "incomplete", "Неполное тестовое окно.");
            var incomplete = await page(route);
            Assert.Contains("Неполное тестовое окно.", incomplete);
            Assert.Contains(saved, incomplete);
            state.PublishLoki(state.Current.Lease!, "unavailable");
            var unavailable = await page(route);
            Assert.Contains("Показаны только уже сохранённые данные.", unavailable);
            Assert.Contains(saved, unavailable);
            Assert.True(await state.TryActivateAsync(new("other.localhost", 5432, "demo", "observer", "synthetic"), default));
            var mismatch = await page(route);
            Assert.Contains("не настроен соответствующий поток Loki", mismatch);
            Assert.DoesNotContain(saved, mismatch);
        });
    }

    [Fact]
    public async Task SessionsKeepApplicationNameAndLinkOnlyToVerifiedHistory()
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var scope = options.Loki!.HistoryKey(profile);
        var now = DateTimeOffset.UtcNow;
        var session = new SessionSnapshot(280, now.AddMinutes(-1), "observer", "demo", null, "active", "Выполняет запрос")
            { ApplicationName = "verified-app" };
        var unmatched = session with { Pid = 281, ApplicationName = "unmatched-app" };
        var key = session.HistoryKey(scope)!;
        state.PublishPostgres(state.Current.Lease!, new([session, unmatched], new(true), now.AddMinutes(-2)));
        await temp.Store.SaveBatchAsync(scope, Ns(now), [new(new(1.ToString("X64"), Ns(now), AuditEventKind.Connection,
            "observer", "demo", null, null, null, "verified-event", null) { SessionKey = key }, [])], default);
        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var sessions = await page("/Sessions?scope=database&activity=active");
            Assert.Contains("Снимок устарел", sessions);
            Assert.Contains("verified-app", sessions);
            Assert.Contains("unmatched-app", sessions);
            var link = Assert.Single(Regex.Matches(sessions, "href=\"(/History[?]session=[^\"]+)\"")).Groups[1].Value;
            Assert.EndsWith(key, link);
            var history = await page(link);
            Assert.Contains("verified-event", history);
            Assert.Contains("application_name (недоверенная метка)", history);
        });
    }

    [DemoPostgresFact]
    public async Task SessionsKeepOnlyCompactApplicationLabelsFromPostgres()
    {
        const string validLabel = "fixture-app_2.1";
        const string invalidLabel = "synthetic note with spaces";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = timeout.Token;
        var port = int.Parse(Environment.GetEnvironmentVariable("DEMO_POSTGRES_PORT") ?? "15432");
        // Use a separate demo role so the monitor backend test can count observer connections independently.
        var profile = new ConnectionProfile("127.0.0.1", port, "demo", "demo_limited", "demo-limited");
        var connection = new NpgsqlConnectionStringBuilder
        {
            Host = profile.Host, Port = profile.Port, Database = profile.Database, Username = profile.User,
            Password = profile.Password, SslMode = SslMode.Disable, GssEncryptionMode = GssEncryptionMode.Disable,
            Pooling = false, ApplicationName = validLabel
        };
        await using var valid = new NpgsqlConnection(connection.ConnectionString);
        connection.ApplicationName = invalidLabel;
        await using var invalid = new NpgsqlConnection(connection.ConnectionString);
        await valid.OpenAsync(ct);
        await invalid.OpenAsync(ct);

        using var temp = new TemporaryStore();
        var options = new AuditorOptions(new ConfigurationBuilder().Build());
        var source = new PostgresSource(SslMode.Disable);
        var state = new ProfileState(source.ProbeAsync);
        Assert.True(await state.TryActivateAsync(profile, ct));
        using var monitor = new PostgresMonitor(state, source, options, NullLogger<PostgresMonitor>.Instance);
        await monitor.StartAsync(ct);
        try
        {
            while (state.Current.Snapshot is null) await Task.Delay(50, ct);
            var snapshot = state.Current.Snapshot!;
            Assert.Equal(validLabel, Assert.Single(snapshot.Sessions, row => row.Pid == valid.ProcessID).ApplicationName);
            Assert.Null(Assert.Single(snapshot.Sessions, row => row.Pid == invalid.ProcessID).ApplicationName);
            await WithPagesAsync(options, state, temp.Store, async page =>
            {
                var sessions = await page("/Sessions?scope=database");
                Assert.Contains("Приложение (недоверенная метка)", sessions);
                Assert.Contains($">{validLabel}</td>", sessions);
                Assert.Contains($"class=\"num\">{invalid.ProcessID}</th>", sessions);
                Assert.DoesNotContain(invalidLabel, sessions);
            });
        }
        finally { await monitor.StopAsync(CancellationToken.None); }
    }

    private static IEnumerable<string> RankingLinks(string html) => Regex.Matches(html, "href=\"(/History[?][^\"]*class=[^\"]+)\"")
        .Select(link => link.Groups[1].Value);

    private static Dictionary<string, Microsoft.Extensions.Primitives.StringValues> Query(string href) => QueryHelpers.ParseQuery(href.Split('?', 2)[1]);

    private static async Task<(AuditorOptions, ProfileState, ConnectionProfile)> ActivateAsync()
    {
        var options = new AuditorOptions(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auditor:Loki:Url"] = "http://localhost/",
            ["Auditor:Loki:Source"] = "synthetic",
            ["Auditor:Loki:PostgresHost"] = "localhost",
            ["Auditor:TrustedAddresses"] = "127.0.0.1",
            ["Auditor:SensitiveTables:0:Database"] = "demo",
            ["Auditor:SensitiveTables:0:Schema"] = "public",
            ["Auditor:SensitiveTables:0:Table"] = "sensitive-records"
        }).Build());
        var state = new ProfileState((_, _) => Task.CompletedTask);
        var profile = new ConnectionProfile("localhost", 5432, "demo", "observer", "synthetic");
        Assert.True(await state.TryActivateAsync(profile, default));
        state.PublishLoki(state.Current.Lease!, "available", readSucceeded: true);
        return (options, state, profile);
    }

    private static async Task WithPagesAsync(AuditorOptions options, ProfileState state, AuditStore store,
        Func<Func<string, Task<string>>, Task> test)
    {
        var ct = CancellationToken.None;
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(IndexModel).Assembly.FullName });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(state);
        builder.Services.AddSingleton(store);
        builder.Services.AddSingleton(new AuditRules(options.TrustedAddresses));
        builder.Services.AddRazorPages();
        await using var app = builder.Build();
        app.MapRazorPages();
        await app.StartAsync(ct);
        using var client = new HttpClient { BaseAddress = new Uri(Assert.Single(app.Urls)) };

        await test(async route => WebUtility.HtmlDecode(await client.GetStringAsync(route, ct)));
    }

    private static long Ns(DateTimeOffset time) => (time.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100;

    private sealed class TemporaryStore : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("auditor-index-page-");
        public AuditStore Store => field ??= new(Path.Combine(directory.FullName, "test.db"));
        public void Dispose() => directory.Delete(recursive: true);
    }
}
