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
    public async Task ReadWarningRequiresTheExactEventRuleAndTarget()
    {
        var store = new AuditStore(path);
        var time = TimestampNs(DateTimeOffset.UtcNow);
        await store.SaveBatchAsync("target", time, [Record(1, time), Record(2, time, database: "other")], None);
        await store.SaveBatchAsync("other", time, [Record(3, time)], None);

        Assert.Equal("reason A", (await store.ReadWarningAsync("target", "demo", Id(1), "a", None))?.Reason);
        Assert.Equal("reason B", (await store.ReadWarningAsync("target", "demo", Id(1), "b", None))?.Reason);
        Assert.Null(await store.ReadWarningAsync("target", "demo", Id(1), "missing", None));
        Assert.Null(await store.ReadWarningAsync("target", "demo", Id(2), "a", None));
        Assert.Null(await store.ReadWarningAsync("target", "demo", Id(3), "a", None));
    }

    [Fact]
    public async Task FlatWarningSearchAppliesLiteralQueryRuleAndHalfOpenPeriodBeforePaging()
    {
        var clock = new TestClock();
        var time = TimestampNs(clock.Now);
        var store = new AuditStore(path, clock: clock);
        NormalizedAuditRecord Address(int id, long at, AuditEventKind kind = AuditEventKind.LoginFailure,
            string name = "Отчёт%_", string db = "demo")
        {
            var record = Record(id, at, kind: kind, database: db);
            return new(record.Event with { ObjectName = name, Role = null, Client = System.Net.IPAddress.Parse("192.0.2.3") },
                [new(AuditRules.UnknownAddress, "Незнакомый адрес")]);
        }
        await store.SaveBatchAsync("target", time, [
            .. Enumerable.Range(1, 51).Select(i => Address(i, time - i)),
            Address(60, time - 52, AuditEventKind.Connection),
            Address(61, time - 1, name: "Отчёт12"),
            Address(62, time), Address(63, time - 53), Address(64, time - 1, db: "other"),
            Record(65, time - 1) with { Warnings = [new(AuditRules.WideUpdate, "Отчёт%_")] },
        ], None);
        await store.SaveBatchAsync("other", time, [Address(66, time - 1)], None);

        var filter = new AuditWarningFilter(Rule: AuditRules.UnknownAddress, SinceNs: time - 52, UntilNs: time,
            Query: "отчёт%_");
        var first = await store.ReadWarningsAsync("target", "demo", None, filter: filter);
        Assert.True(first.HasNext);
        Assert.Equal(Enumerable.Range(1, 50).Select(Id), first.Items.Select(warning => warning.Event.Id));
        var second = await store.ReadWarningsAsync("target", "demo", None, page: 2, filter: filter);
        Assert.False(second.HasNext);
        Assert.Equal(new[] { Id(51), Id(60) }, second.Items.Select(warning => warning.Event.Id));
        foreach (var query in new[] { "192.0.2.3", "KNOWN-ADDR", "незнакомый", "доверенных IP" })
        {
            var match = await store.ReadWarningsAsync("target", "demo", None, filter: filter with { Query = query });
            Assert.Equal(new[] { Id(61) }.Concat(Enumerable.Range(1, 49).Select(Id)), match.Items.Select(warning => warning.Event.Id));
        }
    }

    [Fact]
    public async Task HistoryRoutineFilterRunsBeforePagingAndDoesNotAffectEvidence()
    {
        var clock = new TestClock();
        var time = TimestampNs(clock.Now);
        var store = new AuditStore(path, clock: clock);
        var session = Id(999);
        await store.SaveBatchAsync("target", time, [
            .. Enumerable.Range(3, 51).Select(i => Record(i, time, session, kind: i % 2 == 0 ? AuditEventKind.Connection : AuditEventKind.Disconnection)),
            Record(1, time, kind: AuditEventKind.LoginFailure), Record(2, time),
        ], None);
        var focused = await store.ReadEventsAsync("target", "demo", null, None, hideRoutine: true);
        Assert.False(focused.HasNext);
        Assert.Equal(new[] { Id(2), Id(1) }, focused.Items.Select(item => item.Id));
        Assert.True((await store.ReadEventsAsync("target", "demo", null, None)).HasNext);
        Assert.True((await store.ReadEventsAsync("target", "demo", null, None, sessionKey: session, hideRoutine: true)).HasNext);
        Assert.NotEmpty((await store.ReadEventsAsync("target", "demo", null, None, kind: AuditEventKind.Connection, hideRoutine: true)).Items);
        Assert.Equal(Id(4), Assert.Single((await store.ReadEventsAsync("target", "demo", Id(4), None, hideRoutine: true)).Items).Id);
    }

    [Fact]
    public async Task ReadDashboardBinsHalfOpenScopeAndCountsWarningRowsSeparatelyFromSuspiciousSqlEvents()
    {
        var clock = new TestClock();
        var window = new AuditDashboardWindow(clock.Now, TimeSpan.FromHours(1));
        var store = new AuditStore(path, clock: clock);
        var start = TimestampNs(window.Start);
        var end = TimestampNs(window.End);
        var boundary = TimestampNs(window.BucketStart(1));
        await store.SaveBatchAsync("target", end, [
            Record(1, start - 1), Record(2, end),
            Record(3, start, kind: AuditEventKind.Connection),
            Record(4, boundary - 1, kind: AuditEventKind.Disconnection),
            Record(5, boundary, kind: AuditEventKind.LoginFailure),
            Record(6, end - 1), Record(7, end - 1, database: "other"),
            Record(9, end - 1, kind: AuditEventKind.Connection) with { Warnings = [new(AuditRules.UnknownAddress, "Older unattributed address warning")] },
        ], None);
        await store.SaveBatchAsync("other-source", end, [Record(8, end - 1)], None);

        var summary = await store.ReadDashboardAsync("target", "demo", window, None);
        Assert.Equal(window.End, summary.CollectedThrough);
        Assert.Equal(AuditDashboardWindow.BucketCount, summary.Buckets.Count);
        Assert.Equal(new AuditBucket(1, 1, 0, 0, 0, 4), summary.Buckets[0]);
        Assert.Equal(new AuditBucket(0, 0, 1, 0, 0, 2), summary.Buckets[1]);
        Assert.All(summary.Buckets.Skip(2).SkipLast(1), bucket => Assert.Equal(default, bucket));
        Assert.Equal(new AuditBucket(1, 0, 0, 1, 1, 3), summary.Buckets[^1]);
        Assert.Equal(new[] { (Id(6), "a"), (Id(6), "b"), (Id(5), "a"), (Id(5), "b"), (Id(4), "a") },
            summary.RecentWarnings.Select(warning => (warning.Event.Id, warning.Rule)));
        var failures = await store.ReadEventsAsync("target", "demo", null, None, kind: AuditEventKind.LoginFailure);
        Assert.Equal(Id(5), Assert.Single(failures.Items).Id);
    }

    [Fact]
    public async Task TopRolesCountRetainedPgAuditRecordsNotWarningsOrStatements()
    {
        var clock = new TestClock();
        var window = new AuditDashboardWindow(clock.Now, TimeSpan.FromHours(1));
        var start = TimestampNs(window.Start);
        var end = TimestampNs(window.End);
        var store = new AuditStore(path, clock: clock);
        NormalizedAuditRecord Event(int id, long time, string? role, string? auditClass, string db = "demo",
            AuditEventKind kind = AuditEventKind.Statement)
        {
            var record = Record(id, time, database: db, kind: kind);
            return record with { Event = record.Event with { Role = role, PgAuditClass = auditClass } };
        }
        await store.SaveBatchAsync("target", end, [
            Event(1, start, "bob", "DDL"), Event(2, end - 1, "bob", "WRITE"), Event(3, end - 1, "bob", "WRITE"),
            Event(4, end - 1, "alice", "WRITE"), Event(5, end - 1, "charlie", "DDL"),
            Event(6, start - 1, "wrong", "DDL"), Event(7, end, "wrong", "DDL"),
            Event(8, end - 1, "wrong", "DDL", db: "other"), Event(9, end - 1, null, "WRITE"),
            Event(10, end - 1, "wrong", "ROLE"), Event(11, end - 1, "legacy", null),
            Event(12, end - 1, "wrong", "WRITE", kind: AuditEventKind.Connection),
        ], None);
        await store.SaveBatchAsync("other-source", end, [Event(13, end - 1, "wrong", "WRITE")], None);

        var result = await store.ReadDashboardAsync("target", "demo", window, None);
        Assert.Equal(new AuditRoleActivity[] { new("bob", 1, 2), new("alice", 0, 1), new("charlie", 1, 0) }, result.TopRoles);
    }

    [Fact]
    public async Task ReadDashboardDistinguishesUnconfirmedAndRetainedEmptyHistory()
    {
        var clock = new TestClock();
        var window = new AuditDashboardWindow(clock.Now, TimeSpan.FromHours(24));
        var store = new AuditStore(path, new(1, 1), clock);
        var end = TimestampNs(window.End);
        Assert.Null((await store.ReadDashboardAsync("target", "demo", window, None)).CollectedThrough);
        await store.SaveBatchAsync("target", end, [Record(1, end - 2)], None);
        await store.SaveBatchAsync("other-source", end, [Record(2, end - 1)], None);

        var summary = await store.ReadDashboardAsync("target", "demo", window, None);
        Assert.Equal(window.End, summary.CollectedThrough);
        Assert.All(summary.Buckets, bucket => Assert.Equal(default, bucket));
        Assert.Empty(summary.RecentWarnings);
    }

    [Fact]
    public async Task RuleCountsGroupCatalogRulesWithinTheHalfOpenWindowScopeAndDatabase()
    {
        var clock = new TestClock();
        var window = new AuditDashboardWindow(clock.Now, TimeSpan.FromHours(1));
        var store = new AuditStore(path, clock: clock);
        var start = TimestampNs(window.Start);
        var end = TimestampNs(window.End);
        NormalizedAuditRecord Row(int id, long at, string db, params RuleWarning[] warnings) =>
            Record(id, at, database: db) with { Warnings = warnings };
        await store.SaveBatchAsync("target", end, [
            Row(1, start, "demo", new RuleWarning(AuditRules.WideUpdate, "r"), new RuleWarning(AuditRules.WideDelete, "r")),
            Row(2, end - 1, "demo", new RuleWarning(AuditRules.WideUpdate, "r")),
            Row(3, start, "demo", new RuleWarning("stale-code", "r")),
            Row(4, start - 1, "demo", new RuleWarning(AuditRules.WideUpdate, "r")),
            Row(5, end, "demo", new RuleWarning(AuditRules.WideUpdate, "r")),
            Row(6, start, "other", new RuleWarning(AuditRules.WideUpdate, "r")),
        ], None);
        await store.SaveBatchAsync("other", end, [Row(7, start, "demo", new RuleWarning(AuditRules.WideUpdate, "r"))], None);

        var counts = await store.ReadRuleCountsAsync("target", "demo", window, None);
        Assert.Equal(2, counts[AuditRules.WideUpdate]);
        Assert.Equal(1, counts[AuditRules.WideDelete]);
        Assert.DoesNotContain(AuditRules.UnknownAddress, counts.Keys);
        Assert.DoesNotContain("stale-code", counts.Keys);
    }

    [Fact]
    public async Task RuleSettingsRoundTripKeepsEmptyOverrideAndRejectsUnknownInput()
    {
        var store = new AuditStore(path);
        Assert.Empty((await store.ReadRuleSettingsAsync(None)).DisabledRules);
        Assert.Null((await store.ReadRuleSettingsAsync(None)).TrustedAddressesOverride);

        await store.SaveRuleSettingsAsync(new HashSet<string> { AuditRules.WideDelete }, "192.0.2.9, 2001:db8::1", None);
        var saved = await store.ReadRuleSettingsAsync(None);
        Assert.Equal(new HashSet<string> { AuditRules.WideDelete }, saved.DisabledRules);
        Assert.Equal("192.0.2.9, 2001:db8::1", saved.TrustedAddressesOverride);

        // An explicitly empty override must survive a round trip: it disables the address check.
        await store.SaveRuleSettingsAsync(new HashSet<string>(), "", None);
        var empty = await store.ReadRuleSettingsAsync(None);
        Assert.Empty(empty.DisabledRules);
        Assert.Equal("", empty.TrustedAddressesOverride);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            store.SaveRuleSettingsAsync(new HashSet<string> { "stale-code" }, "192.0.2.9", None));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            store.SaveRuleSettingsAsync(new HashSet<string>(), "192.0.2.9, broken", None));
        // A failed save leaves the previous overrides intact.
        var unchanged = await store.ReadRuleSettingsAsync(None);
        Assert.Empty(unchanged.DisabledRules);
        Assert.Equal("", unchanged.TrustedAddressesOverride);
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
        var legacy = Assert.Single((await store.ReadEventsAsync("target", "demo", null, None)).Items);
        Assert.Null(legacy.ApplicationName);
        Assert.Null(legacy.PgAuditClass);
        Assert.Empty((await store.ReadEventsAsync("target", "demo", null, None, sessionKey: key)).Items);

        var replay = Record(1, time, key);
        await store.SaveBatchAsync("target", time, [replay with { Event = replay.Event with { ApplicationName = "fixture-app", PgAuditClass = "DDL" } }], None);
        var migrated = Assert.Single((await store.ReadEventsAsync("target", "demo", null, None, sessionKey: key)).Items);
        Assert.Equal(Id(1), migrated.Id);
        Assert.Equal("fixture-app", migrated.ApplicationName);
        Assert.Equal("DDL", migrated.PgAuditClass);
    }

    private static NormalizedAuditRecord Record(int id, long time, string? sessionKey = null, string database = "demo",
        AuditEventKind kind = AuditEventKind.Statement) =>
        new(new AuditEvent(Id(id), time, kind, "observer", database, null, "6b16add0.117", null, null, null)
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
