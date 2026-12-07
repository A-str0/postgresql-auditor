using System.Collections.Concurrent;
using System.Data;
using Npgsql;

namespace Auditor;

public enum AuditedObjectKind { Database = 1, Schema, Table }
public enum PrivilegeOrigin { Direct, Inherited, Public, BuiltInRole, Superuser }
public sealed record RoleSnapshot(long Oid, string Name, bool Superuser, bool InheritDefault, bool CreateRole,
    bool CreateDatabase, bool CanLogin, bool Replication, bool BypassRls, int ConnectionLimit);
public sealed record Membership(long Member, long GrantedRole, long Grantor, bool Inherit, bool Set, bool Admin, bool Implicit = false);
public sealed record AclGrant(long Grantee, long Grantor, string Privilege, bool Grantable);
public sealed record FutureGrant(long Owner, string? Schema, string ObjectType, AclGrant? Grant);
public sealed record EffectiveGrant(PrivilegeOrigin Origin, long Via, AclGrant? Acl = null)
{
    public IReadOnlyList<Membership> Inheritance { get; init; } = [];
}
public sealed record ObjectPrivilege(string Privilege, IReadOnlyList<EffectiveGrant> Origins);
public sealed record SensitiveTable(string Database, string Schema, string Table);

public sealed record AuditedObject(long Oid, AuditedObjectKind Kind, string? Schema, string Name, long Owner, bool BuiltInAcl, IReadOnlyList<AclGrant> Acl)
{
    private static readonly IReadOnlyList<string> DatabasePrivileges = ["CONNECT", "CREATE", "TEMPORARY"];
    private static readonly IReadOnlyList<string> SchemaPrivileges = ["USAGE", "CREATE"];
    private static readonly IReadOnlyList<string> TablePrivileges = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"];
    public IReadOnlyList<string> SupportedPrivileges => Kind switch
    {
        AuditedObjectKind.Database => DatabasePrivileges,
        AuditedObjectKind.Schema => SchemaPrivileges,
        _ => TablePrivileges
    };
    public string QualifiedName => Schema is null ? Name : Schema + "." + Name;
}

public sealed class PrivilegeSnapshot(IReadOnlyList<RoleSnapshot> roles, IReadOnlyList<Membership> memberships,
    IReadOnlyList<AuditedObject> objects, IReadOnlyList<FutureGrant> futureGrants)
{
    private readonly Dictionary<long, RoleSnapshot> rolesByOid = roles.ToDictionary(role => role.Oid);
    private readonly ILookup<long, long> inherited = memberships.Where(m => m.Inherit).ToLookup(m => m.Member, m => m.GrantedRole);
    private readonly ILookup<long, Membership> inheritedByGrantedRole = memberships.Where(m => m.Inherit).ToLookup(m => m.GrantedRole);
    private readonly ConcurrentDictionary<long, HashSet<long>> closure = new();
    public IReadOnlyList<RoleSnapshot> Roles { get; } = roles;
    public IReadOnlyList<Membership> Memberships { get; } = memberships;
    public IReadOnlyList<AuditedObject> Objects { get; } = objects;
    public IReadOnlyList<FutureGrant> FutureGrants { get; } = futureGrants;

    public string RoleName(long oid) => oid == 0 ? "PUBLIC" : rolesByOid.TryGetValue(oid, out var role) ? role.Name : $"OID {oid}";

    public AuditedObject? FindTable(string schema, string table) => Objects.FirstOrDefault(target =>
        target.Kind == AuditedObjectKind.Table && target.Schema == schema && target.Name == table);

    public IEnumerable<ObjectPrivilege> ObjectPrivileges(long role, AuditedObject target) => target.SupportedPrivileges
        .Select(privilege => new ObjectPrivilege(privilege, Origins(role, target, privilege)))
        .Where(item => item.Origins.Count > 0);

    public IReadOnlyList<EffectiveGrant> Origins(long role, AuditedObject target, string privilege)
    {
        if (!rolesByOid.TryGetValue(role, out var r) || !target.SupportedPrivileges.Contains(privilege)) return [];
        var usable = closure.GetOrAdd(role, InheritedRoles);
        var origins = new List<EffectiveGrant>();
        if (r.Superuser) origins.Add(new(PrivilegeOrigin.Superuser, role));
        foreach (var grant in target.Acl)
        {
            if (grant.Privilege != privilege) continue;
            if (grant.Grantee == 0) origins.Add(new(PrivilegeOrigin.Public, 0, grant));
            else if (grant.Grantee == role) origins.Add(new(PrivilegeOrigin.Direct, role, grant));
            else if (usable.Contains(grant.Grantee)) origins.Add(new(PrivilegeOrigin.Inherited, grant.Grantee, grant) { Inheritance = InheritanceEdges(role, grant.Grantee, usable) });
        }
        foreach (var via in usable)
        {
            if (!rolesByOid.TryGetValue(via, out var builtIn)) continue;
            var grants = (builtIn.Name, target.Kind, privilege) switch
            {
                ("pg_read_all_data" or "pg_write_all_data", AuditedObjectKind.Schema, "USAGE") => true,
                ("pg_read_all_data", AuditedObjectKind.Table, "SELECT") => true,
                ("pg_write_all_data", AuditedObjectKind.Table, "INSERT" or "UPDATE" or "DELETE") => true,
                ("pg_maintain", AuditedObjectKind.Table, "MAINTAIN") => true,
                _ => false
            };
            if (grants) origins.Add(new(PrivilegeOrigin.BuiltInRole, via) { Inheritance = InheritanceEdges(role, via, usable) });
        }
        return origins;
    }

    private IReadOnlyList<Membership> InheritanceEdges(long role, long via, HashSet<long> usable)
    {
        if (role == via) return [];
        var edges = new List<Membership>();
        var seen = new HashSet<long> { via };
        var remaining = new Queue<long>();
        remaining.Enqueue(via);
        // Forward reachability from role intersected with backward reachability from via retains every contributing grant.
        while (remaining.TryDequeue(out var grantedRole))
            foreach (var edge in inheritedByGrantedRole[grantedRole])
                if (usable.Contains(edge.Member))
                {
                    edges.Add(edge);
                    if (seen.Add(edge.Member)) remaining.Enqueue(edge.Member);
                }
        edges.Reverse();
        return edges.AsReadOnly();
    }

    private HashSet<long> InheritedRoles(long role)
    {
        var seen = new HashSet<long> { role };
        var remaining = new Queue<long>();
        remaining.Enqueue(role);
        while (remaining.TryDequeue(out var member))
            foreach (var parent in inherited[member])
                if (seen.Add(parent)) remaining.Enqueue(parent);
        return seen;
    }
}

public sealed class PrivilegeSource(PostgresSource source)
{
    public async Task<PrivilegeSnapshot> ReadAsync(ConnectionProfile profile, CancellationToken ct)
    {
        await using var connection = await source.OpenAsync(profile, ct);
        await using var transaction = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        return await ReadAsync(connection, transaction, ct);
    }

    internal static async Task<PrivilegeSnapshot> ReadAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, CancellationToken ct)
    {
        const string roleSql = """
            SELECT oid::bigint, rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit
            FROM pg_catalog.pg_roles ORDER BY rolname
            """;
        const string membershipSql = """
            SELECT member::bigint, roleid::bigint, grantor::bigint, inherit_option, set_option, admin_option, false FROM pg_catalog.pg_auth_members
            UNION ALL
            SELECT d.datdba::bigint, r.oid::bigint, d.datdba::bigint, true, true, false, true
            FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_roles r
            WHERE d.datname = current_database() AND r.rolname = 'pg_database_owner'
            ORDER BY 2, 1, 3
            """;
        const string objectSql = """
            WITH user_schemas AS (
                SELECT oid, nspname, nspowner, nspacl FROM pg_catalog.pg_namespace
                WHERE left(nspname, 3) <> 'pg_' AND nspname <> 'information_schema'
            ), objects AS (
                SELECT 1 AS kind, oid, NULL::name AS schema_name, datname AS name, datdba AS owner, datacl AS acl, 'd'::"char" AS acl_type
                FROM pg_catalog.pg_database WHERE datname = current_database()
                UNION ALL SELECT 2, oid, NULL::name, nspname, nspowner, nspacl, 'n'::"char" FROM user_schemas
                UNION ALL SELECT 3, c.oid, n.nspname, c.relname, c.relowner, c.relacl, 'r'::"char"
                FROM pg_catalog.pg_class c JOIN user_schemas n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
            )
            SELECT kind, oid::bigint, schema_name, name, owner::bigint, acl IS NULL,
                   a.grantee::bigint, a.grantor::bigint, a.privilege_type, a.is_grantable
            FROM objects LEFT JOIN LATERAL pg_catalog.aclexplode(COALESCE(acl, pg_catalog.acldefault(acl_type, owner))) a ON true
            ORDER BY kind, schema_name, name, oid, a.grantee, a.privilege_type, a.grantor
            """;
        const string defaultSql = """
            SELECT d.defaclrole::bigint, n.nspname, d.defaclobjtype::text, a.grantee::bigint, a.grantor::bigint, a.privilege_type, a.is_grantable
            FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
            LEFT JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a ON true
            ORDER BY d.defaclrole, n.nspname, d.defaclobjtype, a.grantee, a.privilege_type
            """;
        var roles = await Read(roleSql, r => new RoleSnapshot(r.GetInt64(0), r.GetString(1), r.GetBoolean(2), r.GetBoolean(3), r.GetBoolean(4),
            r.GetBoolean(5), r.GetBoolean(6), r.GetBoolean(7), r.GetBoolean(8), r.GetInt32(9)));
        var memberships = await Read(membershipSql, r => new Membership(r.GetInt64(0), r.GetInt64(1), r.GetInt64(2), r.GetBoolean(3), r.GetBoolean(4), r.GetBoolean(5), r.GetBoolean(6)));
        var objectRows = await Read(objectSql, r => (Kind: (AuditedObjectKind)r.GetInt32(0), Oid: r.GetInt64(1), Schema: PostgresSource.Text(r, 2),
            Name: r.GetString(3), Owner: r.GetInt64(4), BuiltIn: r.GetBoolean(5), Grant: Grant(r, 6)));
        var objects = objectRows.GroupBy(x => (x.Kind, x.Oid, x.Schema, x.Name, x.Owner, x.BuiltIn)).Select(group =>
            new AuditedObject(group.Key.Oid, group.Key.Kind, group.Key.Schema, group.Key.Name, group.Key.Owner, group.Key.BuiltIn, group.Select(row => row.Grant).OfType<AclGrant>().ToArray())).ToArray();
        var grants = await Read(defaultSql, r => new FutureGrant(r.GetInt64(0), PostgresSource.Text(r, 1), r.GetString(2), Grant(r, 3)));
        return new(roles, memberships, objects, grants);

        async Task<List<T>> Read<T>(string text, Func<NpgsqlDataReader, T> item)
        {
            await using var command = new NpgsqlCommand(text, connection, transaction);
            await using var reader = await command.ExecuteReaderAsync(ct);
            var results = new List<T>();
            while (await reader.ReadAsync(ct)) results.Add(item(reader));
            return results;
        }
    }

    private static AclGrant? Grant(NpgsqlDataReader reader, int index) => reader.IsDBNull(index) ? null :
        new(reader.GetInt64(index), reader.GetInt64(index + 1), reader.GetString(index + 2), reader.GetBoolean(index + 3));
}
