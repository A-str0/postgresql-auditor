using Auditor;

public sealed class HistoryTests : IDisposable
{
    private readonly string path = Path.Combine(Path.GetTempPath(), $"auditor-test-{Guid.NewGuid():N}.db");
    private static readonly CancellationToken None = CancellationToken.None;
    private const long Now = 1_800_000_000_000_000_000;
    private static readonly HistoryWindow Window = new(10, 2, 0, 4, 3, 64);
    private AuditStore Store => new(path, clock: new FixtureClock());

    private sealed class FixtureClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
    }

    [Fact]
    public void ParsesConnectionAndAuditFixtures()
    {
        var entry = Entry(Now, 1);
        Assert.Equal(AuditEventKind.Connection, PostgresLogParser.Parse(entry)!.Kind);
        var failed = entry with { Line = """{"dbname":"demo","user":"someone","error_severity":"FATAL","state_code":"28P01","remote_host":"127.0.0.2"}""" };
        Assert.Equal(AuditEventKind.LoginFailure, PostgresLogParser.Parse(failed)!.Kind);
        var disconnected = entry with { Line = """{"dbname":"demo","message":"disconnection: session time: 0:00:09"}""" };
        Assert.Equal(AuditEventKind.Disconnection, PostgresLogParser.Parse(disconnected)!.Kind);
        var audit = entry with { Line = """{"dbname":"demo","message":"AUDIT: SESSION,1,1,WRITE,UPDATE,TABLE,fixture.sample,\"UPDATE fixture.sample SET note='a,b'\",<not logged>"}""" };
        var parsed = PostgresLogParser.Parse(audit)!;
        Assert.Equal(AuditEventKind.Statement, parsed.Kind);
        Assert.Equal("fixture.sample", parsed.ObjectName);
        Assert.Equal("WRITE", parsed.PgAuditClass);
        Assert.Equal("UPDATE fixture.sample SET note='a,b'", parsed.Sql);
        Assert.Null(PostgresLogParser.Parse(entry with { Line = """{"dbname":"demo","message":"arbitrary server log"}""" }));
    }

    [Theory]
    [InlineData("statement: UPDATE fixture.sample SET id=1")]
    [InlineData("execute <unnamed>: UPDATE fixture.sample SET id=$1")]
    public async Task IgnoresNativeStatementEchoesEvenIfTheyReachLoki(string message)
    {
        var store = Store;
        var line = System.Text.Json.JsonSerializer.Serialize(new { dbname = "demo", message });
        var entry = Entry(Now - 1, 1) with { Line = line };
        Assert.Equal("available", (await Poll(store, new Logs([entry])).RunOnceAsync(None)).Status);
        Assert.Empty((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
    }

    [Theory]
    [InlineData("fixture-app_2.1", "fixture-app_2.1")]
    [InlineData("synthetic 'secret'", null)]
    [InlineData("fixture\nclient", null)]
    [InlineData("0123456789012345678901234567890123456789012345678901234567890123", null)]
    [InlineData("", null)]
    public void KeepsOnlyCompactApplicationLabels(string label, string? expected)
    {
        var line = System.Text.Json.JsonSerializer.Serialize(new
        {
            dbname = "demo", message = "connection authorized:", application_name = label
        });
        Assert.Equal(expected, PostgresLogParser.Parse(Entry(Now, 1) with { Line = line })!.ApplicationName);
    }

    [Theory]
    [InlineData("user=observer database=demo application_name=startup-1", null, "startup-1")]
    [InlineData("user=other database=demo application_name=startup-1", null, null)]
    [InlineData("user=observer database=demo application_name=not a label", null, null)]
    [InlineData("user=observer database=demo application_name=startup-1", "json-1", "json-1")]
    public void ReadsCompactStartupLabelFromMatchingAuthorizationMessage(string suffix, string? jsonLabel, string? expected)
    {
        var line = System.Text.Json.JsonSerializer.Serialize(new
        {
            dbname = "demo", user = "observer", message = "connection authorized: " + suffix, application_name = jsonLabel
        });
        Assert.Equal(expected, PostgresLogParser.Parse(Entry(Now, 1) with { Line = line })!.ApplicationName);
    }

    [Fact]
    public async Task AuditWithVerifiedOptionalRowCountIsNormalized()
    {
        var store = Store;
        var entry = Entry(Now - 1, 1) with { Line = """{"dbname":"demo","message":"AUDIT: SESSION,2,1,WRITE,UPDATE,TABLE,fixture.sample,UPDATE fixture.sample SET id=id+1,<not logged>,2"}""" };
        var result = await Poll(store, new Logs([entry])).RunOnceAsync(None);
        Assert.Equal("available", result.Status);
        var item = Assert.Single((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
        Assert.Equal("fixture.sample", item.ObjectName);
        Assert.Equal("wide-update", Assert.Single((await store.ReadWarningsAsync("scope", "demo", None)).Items).Rule);
    }

    [Fact]
    public async Task UnsupportedSelectedAuditRemainsVisibleAfterEmptyPollAndRestart()
    {
        var store = Store;
        var entry = Entry(Now - 3, 1) with { Line = """{"dbname":"demo","message":"AUDIT: SESSION,2,1,WRITE,UPDATE,TABLE,fixture.sample,<not logged>,<not logged>,unverified"}""" };
        var other = entry with { Line = entry.Line.Replace("\"demo\"", "\"other\"") };
        Assert.Equal("available", (await Poll(store, new Logs([other])).RunOnceAsync(None)).Status);
        await store.SaveBatchAsync("selected", Now - 3, [], None);
        var result = await Poll(store, new Logs([entry]), "selected").RunOnceAsync(None);
        Assert.Equal("incomplete", result.Status);
        Assert.Contains("pgAudit", result.Detail);
        Assert.DoesNotContain("unverified", result.Detail);
        Assert.Equal(Now, await store.ReadCursorAsync("selected", None));
        Assert.Empty((await store.ReadEventsAsync("selected", "demo", null, None)).Items);
        var restarted = await Poll(Store, new Logs([]), "selected", Now + 10).RunOnceAsync(None);
        Assert.Equal("incomplete", restarted.Status);
        Assert.Contains("pgAudit", restarted.Detail);
    }

    [Theory]
    [InlineData("""{"message":"AUDIT: SESSION,1,1,READ,SELECT,,,SELECT 1,<not logged>"}""")]
    [InlineData("""{"dbname":"demo","message":"AUDIT: SESSION,new-layout,READ,SELECT,TABLE,fixture.sample,SELECT 1,<not logged>"}""")]
    public async Task UnattributedOrInvalidAuditIsNotSilentlySkipped(string line)
    {
        var store = Store;
        var result = await Poll(store, new Logs([Entry(Now - 1, 1) with { Line = line }])).RunOnceAsync(None);
        Assert.Equal("incomplete", result.Status);
        Assert.True(result.ReadSucceeded);
        Assert.Contains("pgAudit", result.Detail);
        Assert.Empty((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
        Assert.Equal(Now, await store.ReadCursorAsync("scope", None));
        var restarted = await Poll(Store, new Logs([]), now: Now + 10).RunOnceAsync(None);
        Assert.Equal("incomplete", restarted.Status);
        Assert.Contains("pgAudit", restarted.Detail);
    }

    [Fact]
    public async Task WarnedLokiResponseDoesNotAdvanceCursor()
    {
        var store = Store;
        await store.SaveBatchAsync("scope", Now - 4, [], None);
        using var http = new HttpClient(new LokiResponse("""{"status":"success","data":{"resultType":"streams","result":[]},"warnings":["partial result with private data"]}"""))
            { BaseAddress = new Uri("http://loki.invalid/") };
        var result = await Poll(store, new LokiClient(http, "fixture")).RunOnceAsync(None);
        Assert.Equal("incomplete", result.Status);
        Assert.False(result.ReadSucceeded);
        Assert.Contains("Loki", result.Detail);
        Assert.DoesNotContain("private data", result.Detail);
        Assert.Equal(Now - 4, await store.ReadCursorAsync("scope", None));
    }

    [Fact]
    public async Task QueryDeadlineIsIncompleteAndKeepsInitialLookbackOnRetry()
    {
        var store = Store;
        var now = Now;
        var logs = new Logs([Entry(Now - 3, 1)]) { StallOnce = true };
        var poller = new HistoryPoller(logs, store, "scope", "demo", Window, () => now, Rules(), NoSensitiveObjects);
        var blocked = await poller.RunOnceAsync(None, TimeSpan.FromMilliseconds(30));
        Assert.Equal("incomplete", blocked.Status);
        Assert.False(blocked.ReadSucceeded);
        Assert.Contains("лимит времени", blocked.Detail);
        Assert.Null(await store.ReadCursorAsync("scope", None));
        now += 5;
        Assert.True((await poller.RunOnceAsync(None)).ReadSucceeded);
        Assert.Single((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
    }

    [Fact]
    public async Task LokiRequestTimeoutRetriesSmallerWindow()
    {
        var store = Store;
        await store.SaveBatchAsync("scope", Now - 8, [], None);
        using var http = new HttpClient(new StalledLokiResponse())
            { BaseAddress = new Uri("http://loki.invalid/"), Timeout = TimeSpan.FromMilliseconds(30) };
        var poller = Poll(store, new LokiClient(http, "fixture"));
        var blocked = await poller.RunOnceAsync(None);
        Assert.Equal("incomplete", blocked.Status);
        Assert.Contains("исчерпан лимит времени чтения, позиция чтения не изменена", blocked.Detail);
        Assert.Contains("меньшим окном", blocked.Detail);
        Assert.Equal(Now - 8, await store.ReadCursorAsync("scope", None));
        Assert.True((await poller.RunOnceAsync(None)).CatchingUp);
        Assert.Equal(Now - 4, await store.ReadCursorAsync("scope", None));
    }

    [Theory]
    [InlineData("6b16add0.117", "2026-12-07 13:00:00 UTC", 279, true)]
    [InlineData("6b16add0.117", "2026-12-07 13:00:01 UTC", 279, false)]
    [InlineData("6b16add0.117", "2026-12-07 13:00:00 UTC", 280, false)]
    [InlineData("6b16add0.117", null, 279, false)]
    public void OnlyVerifiedPostgresSessionIdsCorrelate(string id, string? start, int pid, bool correlates)
    {
        var entry = Entry(Now, 1) with { Line = System.Text.Json.JsonSerializer.Serialize(new
        {
            dbname = "demo", session_id = id, session_start = start, pid,
            backend_type = "client backend", message = "connection authorized: user=observer database=demo"
        }) };
        var parsed = PostgresLogParser.Parse(entry)!;
        Assert.Equal(id, parsed.SessionId);
        Assert.Equal(correlates ? "6b16add0.117" : null, parsed.VerifiedSessionId);
    }

    [Fact]
    public async Task EmptyWindowIsAvailable()
    {
        var store = Store;
        var result = await Poll(store, new Logs([])).RunOnceAsync(None);
        Assert.Equal("available", result.Status);
        Assert.Equal(Now, await store.ReadCursorAsync("scope", None));
        Assert.Empty((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
    }

    [Fact]
    public async Task SaturatedWindowDoesNotLoseRecords()
    {
        var store = Store;
        var result = await Poll(store, new Logs([Entry(Now - 4, 1), Entry(Now - 3, 2), Entry(Now - 2, 3)])).RunOnceAsync(None);
        Assert.Equal("available", result.Status);
        Assert.Equal(3, (await store.ReadEventsAsync("scope", "demo", null, None)).Items.Count);
    }

    [Fact]
    public async Task FailedReadDoesNotAdvanceCursorOrCommitFirstHalf()
    {
        var store = Store;
        await store.SaveBatchAsync("scope", Now - 4, [], None);
        var logs = new Logs([Entry(Now - 4, 1), Entry(Now - 3, 2), Entry(Now - 2, 3)]) { FailWhenStartingAt = Now - 3 };
        var result = await Poll(store, logs).RunOnceAsync(None);
        Assert.Equal("unavailable", result.Status);
        Assert.Equal(Now - 4, await store.ReadCursorAsync("scope", None));
        Assert.Empty((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
    }

    [Fact]
    public async Task SaturatedSingleTimestampIsIncompleteWithoutAdvance()
    {
        var store = Store;
        var result = await Poll(store, new Logs([Entry(Now - 1, 1), Entry(Now - 1, 2), Entry(Now - 1, 3)])).RunOnceAsync(None);
        Assert.Equal("incomplete", result.Status);
        Assert.Null(await store.ReadCursorAsync("scope", None));
        Assert.Empty((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
    }

    [Fact]
    public async Task QueryBudgetRetriesSmallerWindowAndReachesLaterEvents()
    {
        var store = Store;
        await store.SaveBatchAsync("scope", Now, [], None);
        var logs = new Logs([Entry(Now + 2, 1), Entry(Now + 3, 2), Entry(Now + 9, 3)]);
        var poller = new HistoryPoller(logs, store, "scope", "demo", Window with { MaxQueries = 2 }, () => Now + 10,
            Rules(), NoSensitiveObjects);
        var blocked = await poller.RunOnceAsync(None);
        Assert.Equal("incomplete", blocked.Status);
        Assert.Contains((Now + 4).ToString(), blocked.Detail);
        Assert.Equal(Now, await store.ReadCursorAsync("scope", None));
        Assert.True((await poller.RunOnceAsync(None)).CatchingUp);
        Assert.Equal(Now + 5, await store.ReadCursorAsync("scope", None));
        await poller.RunOnceAsync(None);
        Assert.Equal(Now + 10, await store.ReadCursorAsync("scope", None));
        Assert.Equal(3, (await store.ReadEventsAsync("scope", "demo", null, None)).Items.Count);
    }

    [Fact]
    public async Task PersistedCursorStopsAtSaturatedTimestampUntilSourceCanServeIt()
    {
        var store = Store;
        await store.SaveBatchAsync("scope", Now, [], None);
        var blockedAt = Now + 1;
        var later = Entry(Now + 3, 4);
        var blocked = await Poll(store, new Logs([Entry(blockedAt, 1), Entry(blockedAt, 2), Entry(blockedAt, 3), later]), now: Now + 5).RunOnceAsync(None);
        Assert.Equal("incomplete", blocked.Status);
        Assert.Contains($"[{blockedAt}, {blockedAt + 1})", blocked.Detail);
        Assert.Equal(Now, await store.ReadCursorAsync("scope", None));
        Assert.Empty((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
        var recovered = await Poll(store, new Logs([Entry(blockedAt, 1), Entry(blockedAt, 2), Entry(blockedAt + 1, 3), later]), now: Now + 5).RunOnceAsync(None);
        Assert.Equal("available", recovered.Status);
        Assert.Equal(Now + 5, await store.ReadCursorAsync("scope", None));
        Assert.Equal(4, (await store.ReadEventsAsync("scope", "demo", null, None)).Items.Count);
    }

    [Fact]
    public async Task DisabledRuleSkipsNewEventsAndReEnablesWithoutRestart()
    {
        var store = Store;
        var line = """{"dbname":"demo","message":"AUDIT: SESSION,1,1,WRITE,DELETE,TABLE,fixture.sample,DELETE FROM fixture.sample,<not logged>"}""";
        // The first event sits outside the 2-second replay overlap so re-enabling cannot backfill its warning.
        var logs = new Logs([Entry(Now - 3, 1) with { Line = line }, Entry(Now + 5, 2) with { Line = line }]);
        var templates = RuleTemplates.Defaults([], DateTimeOffset.UtcNow);
        var wideDeleteEnabled = false;
        var now = Now;
        var poller = new HistoryPoller(logs, store, "scope", "demo", Window, () => now,
            _ => Task.FromResult<IReadOnlyList<RuleDefinition>>(templates
                .Where(rule => rule.Active && (wideDeleteEnabled || rule.Id != AuditRules.WideDelete)).ToArray()),
            NoSensitiveObjects);
        await poller.RunOnceAsync(None);
        Assert.Single((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
        Assert.Empty((await store.ReadWarningsAsync("scope", "demo", None)).Items);

        wideDeleteEnabled = true;
        now += 10;
        await poller.RunOnceAsync(None);
        Assert.Equal(2, (await store.ReadEventsAsync("scope", "demo", null, None)).Items.Count);
        Assert.Equal("wide-delete", Assert.Single((await store.ReadWarningsAsync("scope", "demo", None)).Items).Rule);
    }

    [Fact]
    public async Task ReplayAfterRestartIsIdempotent()
    {
        await Poll(Store, new Logs([Entry(Now - 1, 1)])).RunOnceAsync(None);
        // A collector can resend the same PostgreSQL session/log-line with a new Loki timestamp.
        await Poll(Store, new Logs([Entry(Now, 1)]), now: Now + 1).RunOnceAsync(None);
        Assert.Single((await Store.ReadEventsAsync("scope", "demo", null, None)).Items);
        Assert.Equal(Now + 1, await Store.ReadCursorAsync("scope", None));
    }

    [Fact]
    public async Task HistoryIsScopedToTarget()
    {
        var logs = new Logs([Entry(Now - 3, 1), Entry(Now - 2, 2, "other")]);
        await Poll(Store, logs).RunOnceAsync(None);
        await Poll(Store, logs, "other-source").RunOnceAsync(None);
        Assert.Single((await Store.ReadEventsAsync("scope", "demo", null, None)).Items);
        Assert.Empty((await Store.ReadEventsAsync("scope", "other", null, None)).Items);
        Assert.Empty((await Store.ReadEventsAsync("unknown-source", "demo", null, None)).Items);
        Assert.NotEqual((await Store.ReadEventsAsync("scope", "demo", null, None)).Items[0].Id,
            (await Store.ReadEventsAsync("other-source", "demo", null, None)).Items[0].Id);
    }

    [Fact]
    public async Task NormalizationStoresWarningsOnceAndNeverPersistsStatementText()
    {
        const string marker = "synthetic-secret-fragment";
        var source = Entry(Now - 1, 9) with
        {
            Line = """{"dbname":"demo","session_start":"2026-12-07 12:00:00 UTC","session_id":"abc.2","line_num":9,"application_name":"synthetic-client","message":"AUDIT: SESSION,1,1,WRITE,UPDATE,,fixture.sample,UPDATE fixture.sample SET note='synthetic-secret-fragment',<not logged>"}"""
        };
        await Poll(Store, new Logs([source])).RunOnceAsync(None);
        await Poll(Store, new Logs([source with { TimestampNs = Now }]), now: Now + 1).RunOnceAsync(None);
        var warning = Assert.Single((await Store.ReadWarningsAsync("scope", "demo", None)).Items);
        Assert.Equal("wide-update", warning.Rule);
        Assert.Equal("synthetic-client", warning.Event.ApplicationName);
        Assert.Equal("WRITE", warning.Event.PgAuditClass);
        Assert.Equal(warning.Event.Id, Assert.Single((await Store.ReadEventsAsync("scope", "demo", warning.Event.Id, None)).Items).Id);
        Assert.Empty((await Store.ReadWarningsAsync("scope", "other", None)).Items);
        foreach (var file in new[] { path, path + "-wal" }.Where(File.Exists))
            Assert.DoesNotContain(marker, System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(file)), StringComparison.Ordinal);
    }

    private static HistoryPoller Poll(AuditStore store, ILogSource logs, string scope = "scope", long now = Now) =>
        new(logs, store, scope, "demo", Window, () => now, Rules(), NoSensitiveObjects);

    private static Func<CancellationToken, Task<IReadOnlyList<RuleDefinition>>> Rules(IReadOnlyList<RuleDefinition>? rules = null) =>
        _ => Task.FromResult(rules ?? ActiveTemplates());

    private static IReadOnlyList<RuleDefinition> ActiveTemplates() =>
        RuleTemplates.Defaults([], DateTimeOffset.UtcNow).Where(rule => rule.Active).ToArray();

    private static IReadOnlySet<string> NoSensitiveObjects { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    private static LogEntry Entry(long timestamp, int line, string database = "demo") => new(timestamp, new Dictionary<string, string>(),
        $$"""{"timestamp":"2026-12-07 12:00:00.123 UTC","session_start":"2026-12-07 12:00:00 UTC","session_id":"6b16.1","line_num":{{line}},"user":"observer","dbname":"{{database}}","remote_host":"127.0.0.1","message":"connection authorized: user=observer database={{database}}"}""");

    private sealed class Logs(LogEntry[] entries) : ILogSource
    {
        public long? FailWhenStartingAt { get; init; }
        public bool StallOnce { get; set; }
        public async Task<IReadOnlyList<LogEntry>> QueryAsync(long startNs, long endNs, int limit, CancellationToken ct)
        {
            if (startNs == FailWhenStartingAt) throw new HttpRequestException("source unavailable");
            if (StallOnce)
            {
                StallOnce = false;
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }
            return entries.Where(x => x.TimestampNs >= startNs && x.TimestampNs < endNs).Take(limit).ToArray();
        }
    }

    private sealed class LokiResponse(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage { Content = new StringContent(body) });
    }

    private sealed class StalledLokiResponse : HttpMessageHandler
    {
        private int attempts;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (++attempts == 1) await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return new HttpResponseMessage { Content = new StringContent("""{"status":"success","data":{"resultType":"streams","result":[]}}""") };
        }
    }

    public void Dispose()
    {
        foreach (var suffix in new[] { "", "-shm", "-wal" }) File.Delete(path + suffix);
    }
}
