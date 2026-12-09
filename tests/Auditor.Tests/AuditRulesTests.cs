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
        Assert.Contains(new AuditRules(RuleConfiguration.Default).Evaluate(Statement(sql)).Warnings, warning => warning.Rule == rule);

    [Theory]
    [InlineData("SELECT 'DROP TABLE fixture.t', $$TRUNCATE; DELETE FROM fixture.t$$")]
    [InlineData("/* GRANT /* DROP */ */ -- DELETE\nSELECT \"TRUNCATE\" FROM fixture.t")]
    [InlineData("INSERT INTO fixture.t VALUES (E'\\' DROP TABLE ignored')")]
    [InlineData("UPDATE fixture.sample SET note='DROP TABLE' WHERE id=1 -- TRUNCATE")]
    public void IgnoresKeywordsInCommentsAndLiterals(string sql) =>
        Assert.Empty(new AuditRules(RuleConfiguration.Default).Evaluate(Statement(sql)).Warnings);

    [Theory]
    [InlineData("UPDATE fixture.sample SET note=(SELECT note FROM fixture.sample WHERE id=1)", "wide-update")]
    [InlineData("DELETE FROM fixture.sample USING (SELECT id FROM fixture.sample WHERE id=1) x", "wide-delete")]
    [InlineData("WITH q AS (SELECT id FROM fixture.sample WHERE id=1) DELETE FROM fixture.sample", "wide-delete")]
    [InlineData("UPDATE fixture.sample SET note=$note$WHERE id=1$note$ /* WHERE id=2 */", "wide-update")]
    public void NestedWhereIsNotOuterWhere(string sql, string rule) =>
        Assert.Equal(rule, Assert.Single(new AuditRules(RuleConfiguration.Default).Evaluate(Statement(sql)).Warnings).Rule);

    [Theory]
    [InlineData("UPDATE ONLY (fixture.sample) AS s SET note=(SELECT 'demo') WHERE s.id=1 RETURNING s.id")]
    [InlineData("DELETE FROM fixture.sample AS s USING fixture.defaults d WHERE s.id=d.id")]
    [InlineData("WITH q AS (SELECT 1) DELETE FROM fixture.sample WHERE id IN (SELECT * FROM q)")]
    public void OuterWhereSuppressesWideOperationWarning(string sql)
    {
        var result = new AuditRules(RuleConfiguration.Default).Evaluate(Statement(sql));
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
        Assert.Empty(new AuditRules(RuleConfiguration.Default).Evaluate(entry).Warnings);
        Assert.Empty(new AuditRules(RuleConfiguration.FromConfigured("192.0.2.3, ::1")).Evaluate(entry).Warnings);
        Assert.Empty(new AuditRules(RuleConfiguration.FromConfigured("192.0.2.1")).Evaluate(entry with { Client = null }).Warnings);
        Assert.Empty(new AuditRules(RuleConfiguration.FromConfigured("192.0.2.3,invalid")).Evaluate(entry).Warnings);
        Assert.Equal("unknown-address", Assert.Single(new AuditRules(RuleConfiguration.FromConfigured("192.0.2.1")).Evaluate(entry).Warnings).Rule);
    }

    [Fact]
    public void DisabledRulesProduceNoWarningsButKeepTheClassification()
    {
        var disabled = new HashSet<string> { AuditRules.WideDelete, AuditRules.DropOrTruncate, AuditRules.UnknownAddress };
        var configuration = new RuleConfiguration { DisabledRules = disabled };
        var result = new AuditRules(configuration).Evaluate(Statement("DELETE FROM fixture.sample"));
        Assert.Empty(result.Warnings);
        Assert.False(result.Classification!.HasUnclassified);
        Assert.Contains(SqlAction.WideDelete, result.Classification.Actions);
        var entry = Statement(null) with { Kind = AuditEventKind.LoginFailure, Client = IPAddress.Parse("192.0.2.3") };
        Assert.Empty(new AuditRules(new RuleConfiguration { DisabledRules = disabled, TrustedAddresses = [IPAddress.Parse("192.0.2.1")] })
            .Evaluate(entry).Warnings);
        Assert.Equal("unknown-address",
            Assert.Single(new AuditRules(new RuleConfiguration { TrustedAddresses = [IPAddress.Parse("192.0.2.1")] })
                .Evaluate(entry).Warnings).Rule);
        // A disabled UPDATE rule does not silence the wide DELETE of the same statement.
        var onlyUpdate = new RuleConfiguration { DisabledRules = new HashSet<string> { AuditRules.WideUpdate } };
        Assert.Equal("wide-delete", Assert.Single(new AuditRules(onlyUpdate).Evaluate(Statement("DELETE FROM fixture.sample")).Warnings).Rule);
    }

    [Fact]
    public void AddressParsingNormalizesDeduplicatesAndRejectsInvalidInput()
    {
        Assert.True(RuleConfiguration.TryParseAddresses(null, out var empty, out var error));
        Assert.Null(error);
        Assert.Empty(empty);
        Assert.True(RuleConfiguration.TryParseAddresses("  192.0.2.9 , ::ffff:192.0.2.9, 2001:DB8::1 , 192.0.2.9 ",
            out var addresses, out error));
        Assert.Null(error);
        Assert.Equal([IPAddress.Parse("192.0.2.9"), IPAddress.Parse("2001:db8::1")], addresses);
        foreach (var invalid in new[] { "192.0.2.9, nope", "192.0.2.0/24", "fe80::1%eth0", ",", "192.0.2.9,," })
        {
            Assert.False(RuleConfiguration.TryParseAddresses(invalid, out var rejected, out var reason), invalid);
            Assert.Empty(rejected);
            Assert.NotNull(reason);
        }
    }

    [Fact]
    public void EffectiveConfigurationPrefersSavedOverrideAndFiltersUnknownRules()
    {
        // No override: the configured value applies, including its invalid form.
        var fromConfig = RuleConfiguration.Resolve("192.0.2.1, ::1", RuleSettings.None);
        Assert.True(fromConfig.AddressCheckEnabled);
        Assert.False(fromConfig.AddressConfigurationInvalid);
        var invalidConfig = RuleConfiguration.Resolve("192.0.2.1,broken", RuleSettings.None);
        Assert.False(invalidConfig.AddressCheckEnabled);
        Assert.True(invalidConfig.AddressConfigurationInvalid);
        // A saved override replaces the configured value; an explicit empty override disables the check.
        var overridden = RuleConfiguration.Resolve("192.0.2.1, ::1", new(new HashSet<string>(), "198.51.100.7"));
        Assert.Equal([IPAddress.Parse("198.51.100.7")], overridden.TrustedAddresses);
        Assert.False(overridden.AddressConfigurationInvalid);
        var disabledCheck = RuleConfiguration.Resolve("192.0.2.1, ::1", new(new HashSet<string>(), ""));
        Assert.False(disabledCheck.AddressCheckEnabled);
        Assert.False(disabledCheck.AddressConfigurationInvalid);
        // Unknown persisted codes are ignored; every rule is enabled by default.
        var withUnknown = RuleConfiguration.Resolve(null, new(new HashSet<string> { "wide-delete", "stale-code" }, null));
        Assert.Equal(AuditRules.WideDelete, Assert.Single(withUnknown.DisabledRules));
        Assert.True(RuleConfiguration.Default.IsEnabled(AuditRules.WideDelete));
    }

    [Fact]
    public void MultiStatementKeepsRecognizedWarningsAlongsideUnknownParts()
    {
        var result = new AuditRules(RuleConfiguration.Default).Evaluate(Statement("SELECT $$DROP; TRUNCATE$$; ANALYZE fixture.sample; DELETE FROM fixture.sample"));
        Assert.True(result.Classification!.HasUnclassified);
        Assert.Equal("wide-delete", Assert.Single(result.Warnings).Rule);
    }

    private static AuditEventContext Statement(string? sql) => new("identity", 1, AuditEventKind.Statement,
        "demo_admin", "demo", null, null, null, "fixture.sample", sql);
}
