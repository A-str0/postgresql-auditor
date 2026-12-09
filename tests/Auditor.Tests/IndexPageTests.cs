using System.Net;
using System.Globalization;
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
        var rules = new AuditRules(RuleConfiguration.FromConfigured(options.TrustedAddresses));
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
            var navigation = overview.Split("<nav", 2)[1].Split("</nav", 2)[0];
            Assert.Equal(new[] { "/", "/Warnings", "/WarningTrend", "/DdlRanking", "/Sessions", "/Privileges", "/History", "/Rules", "/Settings" },
                Regex.Matches(navigation, "<a href=\"([^\"]+)\"[^>]*>").Select(link => link.Groups[1].Value));
            Assert.Contains("снимок сеансов ещё не получен", overview);
            Assert.DoesNotContain("<h2>Права</h2>", overview);
            Assert.Contains("href=\"/Settings\"", overview);
            foreach (var label in new[] { "Успешные подключения", "Завершения сеансов", "Ошибки входа",
                "Записи pgAudit", "SQL-события с предупреждениями" })
                Assert.Contains($"<div class=\"card-label\">{label}</div>", overview);
            Assert.Contains("<div class=\"card-value\">1</div><div class=\"card-label\">SQL-события с предупреждениями</div>", overview);
            Assert.Equal(12, Regex.Matches(overview, "<tr><td>[0-9]{2}\\.[0-9]{2} [0-9]{2}:[0-9]{2}</td>").Count);
            Assert.Equal(12, Regex.Matches(overview, "<rect class=\"chart-bar\"").Count);
            Assert.Equal(4, Regex.Matches(overview, "<line class=\"chart-grid\"").Count);
            Assert.DoesNotContain("макс:", overview);
            Assert.Contains("href=\"/WarningTrend\"", await page("/Warnings"));

            foreach (var (range, warnings, statements, suspicious, wideDeletes) in new[] { ("1h", 3, 2, 1, 0), ("6h", 4, 3, 2, 1) })
            {
                var html = await page($"/WarningTrend?range={range}");
                Assert.Contains($"Предупреждений за период: {warnings}", html);
                Assert.Contains("<th>Интервал (UTC)</th>", html);
                Assert.Contains("<th class=\"num\">Подключения</th>", html);
                Assert.Contains("<th class=\"num\">Записи pgAudit</th>", html);
                Assert.Equal(12, Regex.Matches(html, "<tr><td>[0-9]{2}\\.[0-9]{2} [0-9]{2}:[0-9]{2}</td>").Count);
                Assert.Equal(12, Regex.Matches(html, "<rect class=\"chart-bar\"").Count);
                Assert.Equal(4, Regex.Matches(html, "<line class=\"chart-grid\"").Count);
                Assert.Contains("<text class=\"chart-value\"", html);
                Assert.Equal(5, Regex.Matches(html, "<text class=\"chart-label\"").Count);
                Assert.Contains($"<tr><td>Всего</td><td class=\"num\">0</td><td class=\"num\">0</td><td class=\"num\">1</td>" +
                    $"<td class=\"num\">{statements}</td><td class=\"num\">{suspicious}</td></tr>", html);
                Assert.Contains("<h2>Сводка по правилам</h2>", html);
                Assert.Contains("<tr><td>Нет в списке доверенных IP</td><td class=\"num\">1</td></tr>", html);
                Assert.Contains($"<tr><td>DELETE без WHERE</td><td class=\"num\">{wideDeletes}</td></tr>", html);
                Assert.Contains("<tr><td>UPDATE без WHERE</td><td class=\"num\">0</td></tr>", html);
            }
        });
    }

    [Fact]
    public async Task OverviewUsesCustomUtcBoundsForDashboardAndHistoryLinks()
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var start = new DateTimeOffset(DateTimeOffset.UtcNow.Date.AddDays(-2).AddHours(10), TimeSpan.Zero);
        var end = start.AddMinutes(1);
        NormalizedAuditRecord Row(int id, long at, string name) =>
            new(new(id.ToString("X64"), at, AuditEventKind.Statement, "observer", "demo", null, null,
                "DROP TABLE", name, null) { PgAuditClass = "DDL" }, [new(AuditRules.DropOrTruncate, "test warning")]);
        await temp.Store.SaveBatchAsync(options.Loki!.HistoryKey(profile), Ns(end),
            [Row(1, Ns(start) - 1, "before-period"), Row(2, Ns(start), "at-start"),
             Row(3, Ns(end) - 1, "inside-period"), Row(4, Ns(end), "at-end")], default);

        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var from = start.ToString("yyyy-MM-dd'T'HH:mm", CultureInfo.InvariantCulture);
            var to = end.ToString("yyyy-MM-dd'T'HH:mm", CultureInfo.InvariantCulture);
            var html = await page($"/?from={from}&to={to}");
            Assert.Contains($"name=\"from\" type=\"datetime-local\" value=\"{from}\"", html);
            Assert.Contains($"name=\"to\" type=\"datetime-local\" value=\"{to}\"", html);
            Assert.Contains($"<td>{start:dd.MM} 10:00:05</td>", html);
            Assert.Contains("<div class=\"card-value\">2</div><div class=\"card-label\">Записи pgAudit</div>", html);
            Assert.Contains("at-start", html);
            Assert.Contains("inside-period", html);
            Assert.DoesNotContain("before-period", html);
            Assert.DoesNotContain("at-end", html);
            var link = Assert.Single(RankingLinks(html));
            Assert.Equal(Ns(start).ToString(), Query(link)["startNs"]);
            Assert.Equal(Ns(end).ToString(), Query(link)["endNs"]);
            var history = await page(link);
            Assert.Contains("at-start", history);
            Assert.Contains("inside-period", history);
            Assert.DoesNotContain("before-period", history);
            Assert.DoesNotContain("at-end", history);

            foreach (var range in new[] { "1h", "6h", "24h" })
                Assert.Contains($"href=\"?range={range}\" class=\"active\"", await page($"/?range={range}"));

            foreach (var query in new[] { $"from={from}", $"from=bad&to={to}", $"from={to}&to={from}",
                $"from={from}&to={from}", $"from={from}&to=9999-12-31T23:59", $"from={from}&from={from}&to={to}" })
            {
                var invalid = await page("/?" + query);
                Assert.Contains("role=\"alert\"", invalid);
                Assert.DoesNotContain("События за период", invalid);
            }
        });
    }

    [Fact]
    public async Task OverviewShowsDistinctPeriodStatesAndLinksRecentWarningsToTheirEvents()
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var scope = options.Loki!.HistoryKey(profile);
        var now = Ns(DateTimeOffset.UtcNow);

        await WithPagesAsync(options, new ProfileState((_, _) => Task.CompletedTask), temp.Store, async page =>
            Assert.Contains("нет активного профиля", await page("/")));
        await WithPagesAsync(options, state, new AuditStore(Path.GetTempPath()), async page =>
        {
            var broken = await page("/");
            Assert.Contains("локальная база недоступна", broken);
            Assert.DoesNotContain("События за период", broken);
        });
        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var unconfirmed = await page("/");
            Assert.Contains("сохранённых данных за период нет", unconfirmed);
            Assert.DoesNotContain("События за период", unconfirmed);

            var record = new AuditEvent(1.ToString("X64"), now - 1, AuditEventKind.Statement, "observer", "demo",
                IPAddress.Parse("198.51.100.7"), null, "DROP TABLE", null, null);
            await temp.Store.SaveBatchAsync(scope, now, [new(record, [new(AuditRules.DropOrTruncate, "Зарегистрировано действие DROP или TRUNCATE; результат и коммит не подтверждены.")])], default);
            RoleSnapshot observer = new(7, "observer", false, true, false, false, true, false, false, -1);
            var admin = observer with { Oid = 9, Name = "catalog-admin", Superuser = true };
            state.PublishPostgres(state.Current.Lease!, new([], new(true)
                { AuditSettingsObserved = true, LogStatementObserved = "mod" }, DateTimeOffset.UtcNow)
            {
                Privileges = new([observer, admin], [], [], []),
                PrivilegesReadAt = DateTimeOffset.UtcNow
            });

            var populated = await page("/");
            Assert.Contains("События за период", populated);
            Assert.Contains("<div class=\"card-value\">0</div><div class=\"card-label\">Сеансы сейчас</div>", populated);
            Assert.DoesNotContain("<h2>Права</h2>", populated);
            Assert.Contains("log_statement=mod", populated);
            Assert.DoesNotContain("снимок прав", populated);
            Assert.DoesNotContain("Позиция чтения Loki", populated);
            Assert.DoesNotContain("<span class=\"muted\">база demo,", populated);
            var warningLink = Regex.Match(populated, "href=\"(/History\\?id=[0-9A-F]{64}&warning=[^\"]+)\"").Groups[1].Value;
            Assert.Contains(AuditRules.DropOrTruncate, warningLink);
            var detail = await page(warningLink);
            Assert.Contains("Причина предупреждения", detail);
            Assert.Contains("результат и коммит не подтверждены", detail);

            state.PublishLoki(state.Current.Lease!, "unavailable");
            var outage = await page("/");
            Assert.Contains("данные из базы", outage);
            Assert.Contains("События за период", outage);
            state.PublishPostgres(state.Current.Lease!, null);
            var postgresDown = await page("/");
            Assert.Contains("PostgreSQL недоступен, показан последний снимок", postgresDown);
        });
    }

    [Fact]
    public async Task RulesPagesListTemplatesAndRejectInvalidDrafts()
    {
        using var temp = new TemporaryStore();
        var (options, state, _) = await ActivateAsync();
        await temp.Store.SeedDefaultRulesAsync(
            RuleTemplates.Defaults([IPAddress.Parse(options.TrustedAddresses!)], DateTimeOffset.UtcNow), default);
        await WithSiteAsync(options, state, temp.Store, async (client, post) =>
        {
            var list = WebUtility.HtmlDecode(await client.GetStringAsync("/Rules"));
            foreach (var code in new[] { AuditRules.UnknownAddress, AuditRules.DropOrTruncate,
                AuditRules.RoleOrPrivilegeChange, AuditRules.WideUpdate, AuditRules.WideDelete })
                Assert.Contains(code, list);
            Assert.Contains("настройки правил", WebUtility.HtmlDecode(await client.GetStringAsync("/Warnings")));

            var editor = WebUtility.HtmlDecode(await client.GetStringAsync("/Rules/Edit?id=" + AuditRules.WideUpdate));
            Assert.Contains("Изменить правило", editor);
            Assert.Contains("UPDATE без WHERE", editor);

            // An invalid CIDR is rejected inline and nothing is stored.
            var invalid = await post("/Rules/Edit",
            [
                new KeyValuePair<string, string>("action", "save"), new("id", ""), new("version", "0"),
                new("name", "Проверка"), new("description", ""), new("severity", "low"),
                new("active", "false"), new("mode", "and"), new("checkPeriod", "24h"),
                new("field[0]", "ClientIp"), new("op[0]", "InCidr"), new("value[0]", "192.0.2.1/99"),
            ]);
            Assert.Contains("некорректный CIDR", invalid);
            Assert.DoesNotContain("правило с таким идентификатором", invalid);
            Assert.Equal(5, (await temp.Store.LoadRulesAsync(default)).Count);

            var saved = await post("/Rules/Edit",
            [
                new KeyValuePair<string, string>("action", "save"), new("id", ""), new("version", "0"),
                new("name", "Широкие изменения"), new("description", ""), new("severity", "high"),
                new("active", "false"), new("mode", "and"), new("checkPeriod", "24h"),
                new("field[0]", "AffectedRows"), new("op[0]", "Greater"), new("value[0]", "500"),
            ]);
            Assert.Contains("/Rules", saved);
            var rules = await temp.Store.LoadRulesAsync(default);
            Assert.Equal(6, rules.Count);
            var created = rules.Single(rule => rule.Name == "Широкие изменения");
            Assert.Equal("high", created.Severity);
            Assert.False(created.Active);
            Assert.Equal(1, created.Version);
            Assert.Equal(RuleOperator.Greater, Assert.Single(created.Conditions).Operator);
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
            var next = Assert.Single(Regex.Matches(first, "<a [^>]+>дальше</a>")).Value;
            var href = Regex.Match(next, "href=\"([^\"]+)\"").Groups[1].Value;
            Assert.Equal("2", Query(href)["p"]);
            foreach (var (key, value) in context) Assert.Equal(value, Query(href)[key]);
            var second = await page(href);
            Assert.Contains("write-only", second);
            Assert.Contains("start-included", second);
            Assert.DoesNotContain("excluded", first + second);
            var previous = Assert.Single(Regex.Matches(second, "<a [^>]+>назад</a>")).Value;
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
            Assert.Contains("ссылка из рейтинга не соответствует", stale);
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
                Assert.Contains("ссылка из рейтинга не соответствует", html);
                Assert.DoesNotContain("test-ddl-event", html);
            }
            foreach (var invalidFilter in new[] { $"/History?historyScope={scope}", link + "&id=" + id, link + "&class=WRITE" })
            {
                var html = await page(invalidFilter);
                Assert.Contains("некорректный фильтр DDL/DML", html);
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
            Assert.Contains("SUPERUSER: catalog-admin", overview);
            Assert.DoesNotContain("Права и источники</th>", overview);
            var tableLink = Assert.Single(Regex.Matches(overview, "href=\"([^\"]+)\">public.sensitive-records</a>"));
            var selectedTable = await page(tableLink.Groups[1].Value);
            Assert.Contains("Права и источники</th>", selectedTable);
            Assert.Contains("SELECT: напрямую", selectedTable);
            Assert.Contains("href=\"/Privileges?role=7\">observer</a>", selectedTable);
            var selectedRole = await page("/Privileges?role=7");
            Assert.Contains("Права роли observer и их источники", selectedRole);
            Assert.Contains("напрямую", selectedRole);
            foreach (var invalid in new[] { "444", "bad" })
            {
                var invalidRole = await page($"/Privileges?role={invalid}");
                Assert.Contains("указанная роль не найдена", invalidRole);
                Assert.DoesNotContain("Права роли observer и их источники", invalidRole);
            }
            Assert.Contains("указанная таблица не настроена", await page("/Privileges?schema=public&table=SENSITIVE-RECORDS"));
            state.PublishPostgres(lease, null);
            var stale = await page("/Privileges?role=7");
            Assert.Contains("снимок устарел", stale);
            Assert.Contains("Права роли observer и их источники", stale);
        });
    }

    [Theory]
    [InlineData("/WarningTrend", "сохранённых SQL-событий", "Предупреждений за период: 1")]
    [InlineData("/DdlRanking", "подходящих записей нет", "class=ddl-dml")]
    public async Task AnalyticsDistinguishEmptyUnconfirmedUnavailableAndStoreFailure(string route, string empty, string saved)
    {
        using var temp = new TemporaryStore();
        var (options, state, profile) = await ActivateAsync();
        var scope = options.Loki!.HistoryKey(profile);
        var cursor = DateTimeOffset.UtcNow;
        var now = Ns(cursor);
        await WithPagesAsync(options, new ProfileState((_, _) => Task.CompletedTask), temp.Store, async page =>
            Assert.Contains("нет активного профиля", await page(route)));
        await WithPagesAsync(options, state, new AuditStore(Path.GetTempPath()), async page =>
        {
            var broken = await page(route);
            Assert.Contains("локальная база недоступна", broken);
            Assert.DoesNotContain(empty, broken);
        });
        await WithPagesAsync(options, state, temp.Store, async page =>
        {
            var unconfirmed = await page(route);
            Assert.Contains("сохранённых данных за период нет", unconfirmed);
            Assert.DoesNotContain("Позиция чтения Loki: ", unconfirmed);
            await temp.Store.SaveBatchAsync(scope, now, [], default);
            var freshButEmpty = await page($"{route}?range=24h");
            Assert.Contains(empty, freshButEmpty);
            Assert.DoesNotContain("Позиция чтения Loki", freshButEmpty);
            Assert.DoesNotContain("<span class=\"muted\">база demo,", freshButEmpty);
            Assert.DoesNotContain("datetime-local", freshButEmpty);
            var record = new AuditEvent(1.ToString("X64"), now - 1, AuditEventKind.Statement, "observer", "demo", null,
                null, null, null, null) { PgAuditClass = "DDL" };
            await temp.Store.SaveBatchAsync(scope, now, [new(record, [new(AuditRules.DropOrTruncate, "test warning")])], default);
            state.PublishLoki(state.Current.Lease!, "incomplete", "неполное тестовое окно");
            var incomplete = await page(route);
            Assert.Contains("неполное тестовое окно", incomplete);
            Assert.Contains(saved, incomplete);
            state.PublishLoki(state.Current.Lease!, "unavailable");
            var unavailable = await page(route);
            Assert.Contains("данные из базы", unavailable);
            Assert.Contains(saved, unavailable);
            Assert.True(await state.TryActivateAsync(new("other.localhost", 5432, "demo", "observer", "synthetic"), default));
            var mismatch = await page(route);
            Assert.Contains("поток Loki для этого профиля не настроен", mismatch);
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
            Assert.Contains("снимок устарел", sessions);
            Assert.Contains("verified-app", sessions);
            Assert.Contains("unmatched-app", sessions);
            var link = Assert.Single(Regex.Matches(sessions, "href=\"(/History[?]session=[^\"]+)\"")).Groups[1].Value;
            Assert.EndsWith(key, link);
            var history = await page(link);
            Assert.Contains("verified-event", history);
            Assert.Contains("<th>Приложение</th>", history);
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
                Assert.Contains("<th>Приложение</th>", sessions);
                Assert.Contains($">{validLabel}</td>", sessions);
                Assert.Contains($">{invalid.ProcessID}</td>", sessions);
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
        builder.Services.AddRazorPages();
        await using var app = builder.Build();
        app.MapRazorPages();
        await app.StartAsync(ct);
        using var client = new HttpClient { BaseAddress = new Uri(Assert.Single(app.Urls)) };

        await test(async route => WebUtility.HtmlDecode(await client.GetStringAsync(route, ct)));
    }

    private static async Task WithSiteAsync(AuditorOptions options, ProfileState state, AuditStore store,
        Func<HttpClient, Func<string, IEnumerable<KeyValuePair<string, string>>, Task<string>>, Task> test)
    {
        var ct = CancellationToken.None;
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(IndexModel).Assembly.FullName });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(state);
        builder.Services.AddSingleton(store);
        builder.Services.AddRazorPages();
        await using var app = builder.Build();
        app.MapRazorPages();
        await app.StartAsync(ct);
        using var client = new HttpClient(new HttpClientHandler { CookieContainer = new() })
        { BaseAddress = new Uri(Assert.Single(app.Urls)) };

        // Antiforgery-protected POST helper mirroring the browser form flow.
        async Task<string> PostAsync(string route, IEnumerable<KeyValuePair<string, string>> fields)
        {
            var form = await client.GetStringAsync(route, ct);
            var token = WebUtility.HtmlDecode(Regex.Match(form,
                "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value);
            Assert.NotEmpty(token);
            using var content = new FormUrlEncodedContent(fields.Append(new KeyValuePair<string, string>("__RequestVerificationToken", token)));
            using var response = await client.PostAsync(route, content, ct);
            return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(ct));
        }

        await test(client, PostAsync);
    }

    private static long Ns(DateTimeOffset time) => (time.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100;

    private sealed class TemporaryStore : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("auditor-index-page-");
        public AuditStore Store => field ??= new(Path.Combine(directory.FullName, "test.db"));
        public void Dispose() => directory.Delete(recursive: true);
    }
}
