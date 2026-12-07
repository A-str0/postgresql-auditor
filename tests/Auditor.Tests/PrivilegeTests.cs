using Auditor;
using Npgsql;
using Microsoft.Extensions.Configuration;

public sealed class DemoPostgresFactAttribute : FactAttribute
{
    public DemoPostgresFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("AUDITOR_TEST_DEMO") != "1")
            Skip = "Set AUDITOR_TEST_DEMO=1 with disposable Compose PostgreSQL on 127.0.0.1 and DEMO_POSTGRES_PORT (default 15432).";
    }
}

public sealed class PrivilegeTests
{
    private static readonly ConnectionProfile Profile = new("127.0.0.1",
        int.Parse(Environment.GetEnvironmentVariable("DEMO_POSTGRES_PORT") ?? "15432"), "demo", "demo_observer", "demo-observer");
    private static readonly CancellationToken None = CancellationToken.None;
    private static PrivilegeSource Source => new(new PostgresSource(SslMode.Disable));

    [Fact]
    public void EvaluatesDirectPublicNestedAndNonInheritedMembership()
    {
        var snapshot = new PrivilegeSnapshot(
            [Role(1, "direct"), Role(2, "parent"), Role(3, "middle"), Role(4, "nested"), Role(5, "noinherit")],
            [new(3, 2, 1, true, true, false), new(4, 3, 1, true, true, false), new(5, 2, 1, false, true, false)],
            [], []);
        var table = new AuditedObject(7, AuditedObjectKind.Table, "fixture", "sample", 2, false,
            [new(1, 2, "SELECT", false), new(0, 2, "REFERENCES", false), new(2, 2, "SELECT", false)]);
        Assert.Equal(PrivilegeOrigin.Direct, Assert.Single(snapshot.Origins(1, table, "SELECT")).Origin);
        Assert.Equal(PrivilegeOrigin.Public, Assert.Single(snapshot.Origins(5, table, "REFERENCES")).Origin);
        Assert.Equal(PrivilegeOrigin.Inherited, Assert.Single(snapshot.Origins(4, table, "SELECT")).Origin);
        Assert.Empty(snapshot.Origins(5, table, "SELECT"));
        Assert.Empty(snapshot.Origins(2, table, "UPDATE"));
    }

    [Fact]
    public void OriginsCarryEveryContributingInheritEdgeAndItsGrantor()
    {
        Membership[] edges = [new(1, 2, 7, true, true, false), new(1, 2, 6, true, false, false),
            new(1, 3, 7, true, false, false), new(2, 4, 7, true, false, false), new(3, 4, 6, true, true, false)];
        var snapshot = new PrivilegeSnapshot(
            [Role(1, "member"), Role(2, "middle1"), Role(3, "middle2"), Role(4, "pg_read_all_data"),
                Role(5, "unrelated"), Role(6, "grantor1"), Role(7, "grantor2")],
            [..edges, new(1, 4, 7, false, true, false), new(1, 5, 7, true, true, false), new(5, 4, 7, false, true, false)],
            [], []);
        var acl = new AclGrant(4, 6, "SELECT", true);
        var table = new AuditedObject(8, AuditedObjectKind.Table, "fixture", "sample", 7, false, [acl]);
        var origins = snapshot.Origins(1, table, "SELECT");
        Assert.Collection(origins,
            origin =>
            {
                Assert.Equal(PrivilegeOrigin.Inherited, origin.Origin);
                Assert.Equal(acl, origin.Acl);
                Assert.Equal(edges.ToHashSet(), origin.Inheritance.ToHashSet());
            },
            origin =>
            {
                Assert.Equal(PrivilegeOrigin.BuiltInRole, origin.Origin);
                Assert.Null(origin.Acl);
                Assert.Equal(edges.ToHashSet(), origin.Inheritance.ToHashSet());
            });
        Assert.All(snapshot.Origins(4, table, "SELECT"), origin => Assert.Empty(origin.Inheritance));
    }

    [Fact]
    public void SensitiveTableConfigurationUsesExactIdentifiersAndDeduplicates()
    {
        var options = new AuditorOptions(new ConfigurationBuilder().AddInMemoryCollection(
            Enumerable.Range(0, 2).SelectMany(index => new Dictionary<string, string?>
            {
                [$"Auditor:SensitiveTables:{index}:Database"] = "demo",
                [$"Auditor:SensitiveTables:{index}:Schema"] = "Fixture.WithDot",
                [$"Auditor:SensitiveTables:{index}:Table"] = "Sample"
            })).Build());
        Assert.Equal(new SensitiveTable("demo", "Fixture.WithDot", "Sample"), Assert.Single(options.SensitiveTables));
        var expected = new AuditedObject(10, AuditedObjectKind.Table, "Fixture.WithDot", "Sample", 1, false, []);
        var snapshot = new PrivilegeSnapshot([Role(1, "admin") with { Superuser = true }], [],
            [expected, expected with { Oid = 11, Schema = "other" }, expected with { Oid = 12, Name = "sample" }], []);
        Assert.Same(expected, snapshot.FindTable("Fixture.WithDot", "Sample"));
        Assert.Null(snapshot.FindTable("fixture.withdot", "Sample"));
        Assert.All(snapshot.ObjectPrivileges(1, expected), item => Assert.Equal(PrivilegeOrigin.Superuser, Assert.Single(item.Origins).Origin));
    }

    [DemoPostgresFact]
    public async Task MatchesPostgresForSupportedPrivileges()
    {
        var snapshot = await Source.ReadAsync(Profile, None);
        await using var connection = new NpgsqlConnection($"Host=127.0.0.1;Port={Profile.Port};Database=demo;Username=demo_observer;Password=demo-observer;SSL Mode=Disable;GSS Encryption Mode=Disable;Options=-c default_transaction_read_only=on");
        await connection.OpenAsync();
        var roles = snapshot.Roles.Where(r => r.Name is "demo_direct" or "demo_nested" or "demo_noinherit" or "demo_public_only" or "demo_admin" or "demo_parent" or "pg_read_all_data" or "pg_write_all_data" or "pg_maintain").ToArray();
        Assert.Equal(9, roles.Length);
        var objects = snapshot.Objects.Where(o => o.Name is "demo" or "public" or "fixture" or "sample" or "defaults" or "owner_acl").ToArray();
        Assert.Equal(6, objects.Length);
        Assert.True(objects.Single(o => o.Name == "defaults").BuiltInAcl);
        foreach (var role in roles)
        foreach (var target in objects)
        foreach (var privilege in target.SupportedPrivileges)
        {
            var function = target.Kind switch { AuditedObjectKind.Database => "has_database_privilege", AuditedObjectKind.Schema => "has_schema_privilege", _ => "has_table_privilege" };
            await using var command = new NpgsqlCommand($"SELECT pg_catalog.{function}($1::oid, $2::oid, $3)", connection);
            command.Parameters.AddWithValue(role.Oid);
            command.Parameters.AddWithValue(target.Oid);
            command.Parameters.AddWithValue(privilege);
            var expected = (bool)(await command.ExecuteScalarAsync())!;
            Assert.True(expected == (snapshot.Origins(role.Oid, target, privilege).Count > 0), $"{role.Name}, {target.Kind} {target.Name}, {privilege}: PostgreSQL={expected}");
        }
    }

    [DemoPostgresFact]
    public async Task DefaultGrantsAreNotExistingObjectGrants()
    {
        var snapshot = await Source.ReadAsync(Profile, None);
        var role = snapshot.Roles.Single(r => r.Name == "demo_direct");
        var table = snapshot.Objects.Single(o => o.Name == "sample");
        Assert.Empty(snapshot.Origins(role.Oid, table, "INSERT"));
        Assert.Contains(snapshot.FutureGrants, g => g.Schema == "fixture" && g.Grant?.Grantee == role.Oid && g.Grant.Privilege == "INSERT");
    }

    private static RoleSnapshot Role(long id, string name) => new(id, name, false, true, false, false, false, false, false, -1);
}
