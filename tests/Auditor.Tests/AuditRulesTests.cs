using System.Net;
using Auditor;

public sealed class AuditRulesTests
{
    [Theory]
    [InlineData("DROP TABLE fixture.throwaway", "drop-or-truncate")]
    [InlineData("TRUNCATE fixture.throwaway", "drop-or-truncate")]
    [InlineData("ALTER ROLE demo_direct NOLOGIN", "role-or-privilege-change")]
    [InlineData("DROP ROLE demo_direct", "role-or-privilege-change")]
    [InlineData("GRANT SELECT ON fixture.sample TO demo_direct", "role-or-privilege-change")]
    [InlineData("REVOKE SELECT ON fixture.sample FROM demo_direct", "role-or-privilege-change")]
    [InlineData("ALTER DEFAULT PRIVILEGES IN SCHEMA fixture GRANT SELECT ON TABLES TO demo_direct", "role-or-privilege-change")]
    [InlineData("UPDATE fixture.sample SET note='demo'", "wide-update")]
    [InlineData("DELETE FROM fixture.sample", "wide-delete")]
    public void FlagsSupportedRiskCommands(string sql, string rule) =>
        Assert.Contains(new AuditRules(null).Evaluate(Statement(sql)).Warnings, warning => warning.Rule == rule);

    [Theory]
    [InlineData("SELECT 'DROP TABLE fixture.t', $$TRUNCATE; DELETE FROM fixture.t$$")]
    [InlineData("/* GRANT /* DROP */ */ -- DELETE\nSELECT \"TRUNCATE\" FROM fixture.t")]
    [InlineData("INSERT INTO fixture.t VALUES (E'\\' DROP TABLE ignored')")]
    [InlineData("UPDATE fixture.sample SET note='DROP TABLE' WHERE id=1 -- TRUNCATE")]
    public void IgnoresKeywordsInCommentsAndLiterals(string sql) =>
        Assert.Empty(new AuditRules(null).Evaluate(Statement(sql)).Warnings);

    [Theory]
    [InlineData("UPDATE fixture.sample SET note=(SELECT note FROM fixture.sample WHERE id=1)", "wide-update")]
    [InlineData("DELETE FROM fixture.sample USING (SELECT id FROM fixture.sample WHERE id=1) x", "wide-delete")]
    [InlineData("WITH q AS (SELECT id FROM fixture.sample WHERE id=1) DELETE FROM fixture.sample", "wide-delete")]
    [InlineData("UPDATE fixture.sample SET note=$note$WHERE id=1$note$ /* WHERE id=2 */", "wide-update")]
    public void NestedWhereIsNotOuterWhere(string sql, string rule) =>
        Assert.Equal(rule, Assert.Single(new AuditRules(null).Evaluate(Statement(sql)).Warnings).Rule);

    [Theory]
    [InlineData("UPDATE ONLY (fixture.sample) AS s SET note=(SELECT 'demo') WHERE s.id=1 RETURNING s.id")]
    [InlineData("DELETE FROM fixture.sample AS s USING fixture.defaults d WHERE s.id=d.id")]
    [InlineData("WITH q AS (SELECT 1) DELETE FROM fixture.sample WHERE id IN (SELECT * FROM q)")]
    public void OuterWhereSuppressesWideOperationWarning(string sql)
    {
        var result = new AuditRules(null).Evaluate(Statement(sql));
        Assert.Empty(result.Warnings);
        Assert.False(result.Classification!.HasUnclassified);
    }

    [Theory]
    [InlineData("ANALYZE fixture.sample")]
    [InlineData("UPDATE fixture.sample SET note='unterminated")]
    [InlineData("UPDATE fixture.sample SET note='words\\' WHERE id = 1")]
    [InlineData("DELETE FROM fixture.sample WHERE")]
    public void UnrecognizedSqlIsNotMarkedSafe(string sql)
    {
        var result = SqlClassifier.Classify(sql);
        Assert.True(result.HasUnclassified);
        Assert.Empty(result.Actions);
    }

    [Fact]
    public void AddressRuleRequiresConfiguredTrustList()
    {
        var entry = Statement(null) with { Kind = AuditEventKind.Connection, Client = IPAddress.Parse("192.0.2.3") };
        Assert.Empty(new AuditRules(null).Evaluate(entry).Warnings);
        Assert.Empty(new AuditRules("192.0.2.3, ::1").Evaluate(entry).Warnings);
        Assert.Empty(new AuditRules("192.0.2.1").Evaluate(entry with { Client = null }).Warnings);
        Assert.Empty(new AuditRules("192.0.2.3,invalid").Evaluate(entry).Warnings);
        Assert.Equal("unknown-address", Assert.Single(new AuditRules("192.0.2.1").Evaluate(entry).Warnings).Rule);
    }

    [Fact]
    public void MultiStatementKeepsRecognizedWarningsAlongsideUnknownParts()
    {
        var result = new AuditRules(null).Evaluate(Statement("SELECT $$DROP; TRUNCATE$$; ANALYZE fixture.sample; DELETE FROM fixture.sample"));
        Assert.True(result.Classification!.HasUnclassified);
        Assert.Equal("wide-delete", Assert.Single(result.Warnings).Rule);
    }

    private static AuditEventContext Statement(string? sql) => new("identity", 1, AuditEventKind.Statement,
        "demo_admin", "demo", null, null, null, "fixture.sample", sql);
}
