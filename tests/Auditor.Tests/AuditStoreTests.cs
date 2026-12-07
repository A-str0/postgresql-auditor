using Auditor;

public sealed class AuditStoreTests : IDisposable
{
    private readonly string path = Path.Combine(Path.GetTempPath(), $"auditor-store-{Guid.NewGuid():N}.db");
    private static readonly CancellationToken None = CancellationToken.None;

    [Fact]
    public async Task SecondPageOrdersTiedEventsAndWarningsWithoutRepeatingRows()
    {
        var store = new AuditStore(path);
        var time = TimestampNs(DateTimeOffset.UtcNow);
        await store.SaveBatchAsync("target", time, Enumerable.Range(1, 51).Select(i => Record(i, time)).ToArray(), None);
        await store.SaveBatchAsync("other", time, [Record(100, time)], None);
        var first = await store.ReadEventsAsync("target", "demo", null, None);
        Assert.True(first.HasNext);
        Assert.Equal(Enumerable.Range(2, 50).Reverse().Select(Id), first.Items.Select(item => item.Id));
        var second = await store.ReadEventsAsync("target", "demo", null, None, page: 2);
        Assert.False(second.HasNext);
        Assert.Equal(Id(1), Assert.Single(second.Items).Id);
        Assert.Equal(Id(1), Assert.Single((await store.ReadEventsAsync("target", "demo", Id(1), None)).Items).Id);

        var warnings = await store.ReadWarningsAsync("target", "demo", None);
        Assert.True(warnings.HasNext);
        Assert.Equal((Id(27), "b"), (warnings.Items[^1].Event.Id, warnings.Items[^1].Rule));
        var moreWarnings = await store.ReadWarningsAsync("target", "demo", None, page: 2);
        Assert.True(moreWarnings.HasNext);
        Assert.Equal((Id(26), "a"), (moreWarnings.Items[0].Event.Id, moreWarnings.Items[0].Rule));
        Assert.Equal(new[] { "a", "b" }, (await store.ReadWarningsAsync("target", "demo", None, page: 3)).Items.Select(item => item.Rule));
    }

    [Fact]
    public async Task RetentionDropsExpiredAndOldestEventsAcrossScopesAndCascadesWarningsWithoutResettingCursors()
    {
        var clock = new TestClock();
        var store = new AuditStore(path, new(1, 2), clock);
        var now = TimestampNs(clock.GetUtcNow());
        var expired = TimestampNs(clock.GetUtcNow().AddDays(-1).AddSeconds(-1));
        await store.SaveBatchAsync("first", now, [Record(4, expired), Record(1, now - 1)], None);
        Assert.Equal(Id(1), Assert.Single((await store.ReadEventsAsync("first", "demo", null, None)).Items).Id);
        await store.SaveBatchAsync("second", now, [Record(2, now), Record(3, now)], None);
        Assert.Empty((await store.ReadWarningsAsync("first", "demo", None)).Items);
        Assert.Equal(new[] { Id(3), Id(2) }, (await store.ReadEventsAsync("second", "demo", null, None)).Items.Select(item => item.Id));
        Assert.Equal(now, await store.ReadCursorAsync("first", None));
        clock.Now = clock.Now.AddDays(2);
        await store.PruneAsync(None);
        Assert.Empty((await store.ReadEventsAsync("second", "demo", null, None)).Items);
        Assert.Equal(now, await store.ReadCursorAsync("second", None));
        using var db = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False");
        db.Open();
        using var query = db.CreateCommand();
        query.CommandText = "SELECT count(*) FROM warnings";
        Assert.Equal(0L, query.ExecuteScalar());
    }

    [Fact]
    public async Task SessionHistoryNeverFallsBackToRawSessionIdOrAnotherTarget()
    {
        var store = new AuditStore(path);
        var time = TimestampNs(DateTimeOffset.UtcNow);
        var snapshot = new SessionSnapshot(279, DateTimeOffset.FromUnixTimeSeconds(0x6b16add0).AddMilliseconds(432),
            "observer", "demo", null, null, "");
        var key = snapshot.HistoryKey("target");
        Assert.NotNull(key);
        await store.SaveBatchAsync("target", time, [Record(1, time, key), Record(2, time), Record(3, time, key, "other")], None);
        await store.SaveBatchAsync("other", time, [Record(4, time, snapshot.HistoryKey("other"))], None);
        Assert.Equal(Id(1), Assert.Single((await store.ReadEventsAsync("target", "demo", null, None, sessionKey: key)).Items).Id);
        Assert.Empty((await store.ReadEventsAsync("other", "demo", null, None, sessionKey: key)).Items);
        var found = await store.FindSessionsAsync("target", "demo", [key!, snapshot.HistoryKey("other")!], None);
        Assert.Equal(key, Assert.Single(found));
    }

    [Fact]
    public async Task UpgradedStoreLinksLegacyEventOnlyAfterVerifiedReplay()
    {
        var time = TimestampNs(DateTimeOffset.UtcNow);
        using (var db = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False"))
        {
            db.Open();
            using var command = db.CreateCommand();
            command.CommandText = """
                CREATE TABLE events (
                    id TEXT PRIMARY KEY, source_key TEXT NOT NULL, time_ns INTEGER NOT NULL, kind INTEGER NOT NULL,
                    role TEXT, database_name TEXT NOT NULL, client TEXT, session_id TEXT, command TEXT, object_name TEXT, classification TEXT
                );
                INSERT INTO events (id, source_key, time_ns, kind, database_name, session_id)
                VALUES ($id, 'target', $time, 4, 'demo', '6b16add0.117');
                """;
            command.Parameters.AddWithValue("$id", Id(1));
            command.Parameters.AddWithValue("$time", time);
            command.ExecuteNonQuery();
        }

        var store = new AuditStore(path);
        var snapshot = new SessionSnapshot(279, DateTimeOffset.FromUnixTimeSeconds(0x6b16add0), "observer", "demo", null, null, "");
        var key = snapshot.HistoryKey("target");
        Assert.Single((await store.ReadEventsAsync("target", "demo", null, None)).Items);
        Assert.Empty((await store.ReadEventsAsync("target", "demo", null, None, sessionKey: key)).Items);

        await store.SaveBatchAsync("target", time, [Record(1, time, key)], None);
        Assert.Equal(Id(1), Assert.Single((await store.ReadEventsAsync("target", "demo", null, None, sessionKey: key)).Items).Id);
    }

    private static NormalizedAuditRecord Record(int id, long time, string? sessionKey = null, string database = "demo") =>
        new(new AuditEvent(Id(id), time, AuditEventKind.Statement, "observer", database, null, "6b16add0.117", null, null, null)
            { SessionKey = sessionKey }, [new("a", "reason A"), new("b", "reason B")]);

    private static string Id(int i) => i.ToString("X64");
    private static long TimestampNs(DateTimeOffset time) => (time.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100;

    private sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    public void Dispose()
    {
        foreach (var suffix in new[] { "", "-shm", "-wal" }) File.Delete(path + suffix);
    }
}
