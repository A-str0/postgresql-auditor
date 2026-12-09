using System.Net;
using System.Text.Json;
using Auditor;

public sealed class RuleEngineTests
{
    private const long Now = 1_800_000_000_000_000_000;
    private static readonly CancellationToken None = None;
    private static readonly HistoryWindow Window = new(10, 2, 0, 4, 3, 64);

    private sealed class RuleTestStore : IDisposable
    {
        private readonly string path = Path.Combine(Path.GetTempPath(), $"rules-test-{Guid.NewGuid():N}.db");
        public AuditStore Store => new(path, clock: new FixedClock());
        public void Dispose() => File.Delete(path);
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
    }

    private sealed record SingleEntry(LogEntry Entry) : ILogSource
    {
        public Task<IReadOnlyList<LogEntry>> QueryAsync(long from, long to, int limit, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<LogEntry>>(new List<LogEntry> { Entry }.Where(e => e.TimestampNs >= from && e.TimestampNs < to).ToList());
    }

    private static RuleCondition Condition(RuleField field, RuleOperator op, string valueJson) => new(field, op, valueJson);

    private static RuleDefinition Rule(params RuleCondition[] conditions) =>
        new("probe", "Проверка", "", "low", true, false, 1, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "and", conditions);

    private static RuleDefinition RuleAny(params RuleCondition[] conditions) =>
        new("probe", "Проверка", "", "low", true, false, 1, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "or", conditions);

    [Fact]
    public void UnknownFieldsNeverFireEvenWithNegation()
    {
        var noRole = new RuleEventContext(Role: null);
        Assert.False(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.Role, RuleOperator.Equals, "\"observer\"")), noRole));
        Assert.False(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.Role, RuleOperator.NotEquals, "\"observer\"")), noRole));
        Assert.False(RuleEngine.Evaluate(RuleAny(
            Condition(RuleField.Role, RuleOperator.NotEquals, "\"observer\""),
            Condition(RuleField.AffectedRows, RuleOperator.Greater, "10")), noRole));
        var known = new RuleEventContext(Role: "demo");
        Assert.True(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.Role, RuleOperator.NotEquals, "\"observer\"")), known));
    }

    [Fact]
    public void AndOrCombineAccordingToThreeValuedLogic()
    {
        var context = new RuleEventContext(Role: "demo", Database: null);
        // AND: false dominates, unknown poisons an otherwise true result.
        Assert.False(RuleEngine.Evaluate(Rule(
            Condition(RuleField.Role, RuleOperator.Equals, "\"demo\""),
            Condition(RuleField.Database, RuleOperator.Equals, "\"demo\"")), context));
        Assert.False(RuleEngine.Evaluate(Rule(
            Condition(RuleField.Role, RuleOperator.NotEquals, "\"demo\""),
            Condition(RuleField.Database, RuleOperator.Equals, "\"demo\"")), context));
        // OR: true dominates.
        Assert.True(RuleEngine.Evaluate(RuleAny(
            Condition(RuleField.Role, RuleOperator.Equals, "\"demo\""),
            Condition(RuleField.Database, RuleOperator.Equals, "\"demo\"")), context));
    }

    [Fact]
    public void CidrHandlesIPv4IPv6AndMappedForms()
    {
        var context = new RuleEventContext(ClientIp: IPAddress.Parse("::ffff:192.0.2.10"));
        Assert.True(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.ClientIp, RuleOperator.InCidr, JsonSerializer.Serialize<string[]>(["192.0.2.0/24"]))), context));
        Assert.True(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.ClientIp, RuleOperator.NotInCidr, JsonSerializer.Serialize<string[]>(["10.0.0.0/8"]))), context));
        Assert.False(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.ClientIp, RuleOperator.InCidr, JsonSerializer.Serialize<string[]>(["192.0.2.0/31"]))), context));
        var v6 = new RuleEventContext(ClientIp: IPAddress.Parse("2001:db8::1"));
        Assert.True(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.ClientIp, RuleOperator.InCidr, JsonSerializer.Serialize<string[]>(["2001:db8::/64"]))), v6));
    }

    [Fact]
    public void StringComparisonsAreOrdinalAndCaseSensitive()
    {
        var context = new RuleEventContext(Role: "Demo");
        Assert.False(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.Role, RuleOperator.Equals, "\"demo\"")), context));
        Assert.True(RuleEngine.Evaluate(Rule(Condition(RuleField.Role, RuleOperator.Contains, JsonSerializer.Serialize("em"))), context));
    }

    [Fact]
    public void RowCountsRequireAValidNumberAndCommandNormalizesOnInput()
    {
        var unknown = new RuleEventContext(AffectedRows: null);
        Assert.False(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.AffectedRows, RuleOperator.Greater, "100")), unknown));
        Assert.True(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.AffectedRows, RuleOperator.GreaterOrEqual, "100")),
            new RuleEventContext(AffectedRows: 100)));
        var normalized = new RuleEventContext(Command: "drop table");
        Assert.Null(RuleEngine.ValidateCondition(Condition(RuleField.Command, RuleOperator.Equals, "\"DROP TABLE\""), out var cleaned));
        Assert.Equal("\"DROP TABLE\"", cleaned.ValueJson);
        Assert.True(RuleEngine.Evaluate(Rule(conditions: Condition(RuleField.Command, RuleOperator.Equals, "\"DROP TABLE\"")), normalized));
    }

    [Fact]
    public void ValidationRejectsBadRules()
    {
        Assert.NotNull(RuleEngine.ValidateRule(Rule(conditions: Condition(RuleField.AffectedRows, RuleOperator.Contains, "1"))));
        Assert.NotNull(RuleEngine.ValidateRule(new("x", "", "", "low", true, false, 1, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "and",
            [Condition(RuleField.Role, RuleOperator.Equals, "\"a\"")])));
        Assert.NotNull(RuleEngine.ValidateRule(Rule(conditions: Condition(RuleField.ClientIp, RuleOperator.InCidr, "\"192.0.2.1/99\""))));
        Assert.NotNull(RuleEngine.ValidateRule(new("x", "Имя", "", "critical", true, false, 1, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "and",
            [Condition(RuleField.Role, RuleOperator.Equals, "\"a\"")])));
        Assert.NotNull(RuleEngine.ValidateRule(Rule(conditions: [.. Enumerable.Range(0, 21).Select(_ => Condition(RuleField.Role, RuleOperator.Equals, "\"a\""))])));
        Assert.Null(RuleEngine.ValidateRule(Rule(conditions: Condition(RuleField.MaskedSql, RuleOperator.Contains, "\"UPDATE\""))));
    }

    [Fact]
    public async Task StoreVersionsRulesAndRejectsLostUpdates()
    {
        using var temp = new RuleTestStore();
        var store = temp.Store;
        var rule = RuleTemplates.Defaults([], DateTimeOffset.UtcNow).Single(r => r.Id == "wide-update");
        var saved = await store.SaveRuleAsync(rule with { Id = "custom-1", Name = "Своё правило", Active = false }, 0, None);
        Assert.Equal(1, saved.Version);
        var updated = await store.SaveRuleAsync(saved with { Name = "Переименованно", Active = true }, saved.Version, None);
        Assert.Equal(2, updated.Version);
        await Assert.ThrowsAsync<RuleConflictException>(() => store.SaveRuleAsync(updated with { Name = "Поздно" }, saved.Version, None));
        var loaded = await store.LoadRulesAsync(None);
        Assert.Equal("Переименованно", Assert.Single(loaded).Name);
        Assert.Equal(2, Assert.Single(loaded).Version);
    }

    [Fact]
    public async Task TemplatesSeedOnceAndReproduceBuiltInSemantics()
    {
        using var temp = new RuleTestStore();
        var store = temp.Store;
        var now = DateTimeOffset.UtcNow;
        Assert.True(await store.SeedDefaultRulesAsync(RuleTemplates.Defaults([IPAddress.Parse("127.0.0.1")], now), None));
        Assert.False(await store.SeedDefaultRulesAsync(RuleTemplates.Defaults([], now), None));
        var rules = await store.LoadRulesAsync(None);
        Assert.Equal(5, rules.Count);
        Assert.All(rules, rule => Assert.Null(RuleEngine.ValidateRule(rule)));
        Assert.Contains(rules, rule => rule.Id == "unknown-address" && rule.Active);
        // The trusted address list lives inside the rule and survives reseeding attempts.
        var unknown = rules.Single(rule => rule.Id == "unknown-address");
        Assert.Contains("\"127.0.0.1/32\"", unknown.Conditions.Single(c => c.Field == RuleField.ClientIp).ValueJson);

        var wideUpdate = rules.Single(rule => rule.Id == "wide-update");
        var statement = new RuleEventContext(EventKind: AuditEventKind.Statement, ClassificationActions: [SqlAction.WideUpdate]);
        var scoped = new RuleEventContext(EventKind: AuditEventKind.Statement, ClassificationActions: [SqlAction.FilteredUpdate]);
        Assert.True(RuleEngine.Evaluate(wideUpdate, statement));
        Assert.False(RuleEngine.Evaluate(wideUpdate, scoped));
    }

    [Fact]
    public async Task PipelineStoresMaskedSqlAndVersionedWarnings()
    {
        using var temp = new RuleTestStore();
        var store = temp.Store;
        Assert.True(await store.SeedDefaultRulesAsync(RuleTemplates.Defaults([IPAddress.Parse("10.0.0.1")], DateTimeOffset.UtcNow), None));
        var active = (await store.LoadRulesAsync(None)).Where(r => r.Active).ToArray();
        var now = Now;
        var line = """{"dbname":"demo","timestamp":"2026-12-07 12:00:00.123 UTC","session_start":"2026-12-07 12:00:00 UTC","session_id":"6b16.1","line_num":1,"user":"demo","remote_host":"127.0.0.1","message":"AUDIT: SESSION,1,1,WRITE,UPDATE,TABLE,fixture.sample,UPDATE fixture.sample SET note='supersecret',,4"}""";
        var logs = new SingleEntry(new LogEntry(now - 1, new Dictionary<string, string>(), line));
        var poller = new HistoryPoller(logs, store, "scope", "demo", Window, () => now,
            _ => Task.FromResult<IReadOnlyList<RuleDefinition>>(active),
            new HashSet<string>(["fixture.sample"], StringComparer.OrdinalIgnoreCase));
        var result = await poller.RunOnceAsync(None);
        Assert.Equal("available", result.Status);

        var saved = Assert.Single((await store.ReadEventsAsync("scope", "demo", null, None)).Items);
        Assert.Equal("UPDATE fixture.sample SET note=?", saved.MaskedSql);
        Assert.Equal("masked", saved.SqlMaskStatus);
        Assert.Equal(SqlMasker.NormalizationVersion, saved.NormalizationVersion);
        Assert.Equal(4, saved.AffectedRows);
        Assert.False(saved.HasWhere);
        Assert.True(saved.SensitiveObject);
        Assert.Contains("WideUpdate", saved.ClassificationActions);

        var warning = Assert.Single((await store.ReadWarningsAsync("scope", "demo", None)).Items);
        Assert.Equal("wide-update", warning.Rule);
        Assert.Equal(1, warning.RuleVersion);
        Assert.Equal("UPDATE без WHERE", warning.RuleName);
        Assert.Equal("medium", warning.Severity);
        Assert.DoesNotContain("supersecret", warning.Reason + saved.MaskedSql);

        // Replaying the same window must not duplicate the stored warning.
        await new HistoryPoller(logs, store, "scope", "demo", Window, () => now + 1,
            _ => Task.FromResult<IReadOnlyList<RuleDefinition>>(active),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)).RunOnceAsync(None);
        Assert.Single((await store.ReadWarningsAsync("scope", "demo", None)).Items);
    }

    [Fact]
    public async Task RuleCheckReadsStoredEventsWithinTheWindow()
    {
        using var temp = new RuleTestStore();
        var store = temp.Store;
        var now = Now;
        var @event = new AuditEvent("E1", now, AuditEventKind.Statement, "demo", "demo", null, null, "UPDATE", "t", null);
        await store.SaveBatchAsync("scope", now, [new(@event, [])], None);
        var inside = await store.ReadRuleCheckEventsAsync("scope", "demo", now - 1, now + 1, 100, None);
        var outside = await store.ReadRuleCheckEventsAsync("scope", "demo", now + 1, now + 2, 100, None);
        Assert.Single(inside);
        Assert.Empty(outside);
    }
}
