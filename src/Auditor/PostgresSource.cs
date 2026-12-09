using System.Net;
using Npgsql;

namespace Auditor;

public sealed record SessionSnapshot(int Pid, DateTimeOffset StartedAt, string? Role, string? Database,
    IPAddress? Client, string? State, string Activity)
{
    public string? ApplicationName { get; init; }

    public string? HistoryKey(string scope) => PostgresSessionId.Format(Pid, StartedAt) is { } id
        ? PostgresSessionId.HistoryKey(scope, id) : null;
}
public sealed record PostgresCoverage(bool FullStatistics)
{
    public bool? AuditSettingsObserved { get; init; }
    /// <summary>The observed log_statement value (expected: all or mod); null when it could not be read.</summary>
    public string? LogStatementObserved { get; init; }
}
public sealed record PostgresSnapshot(IReadOnlyList<SessionSnapshot> Sessions, PostgresCoverage Coverage, DateTimeOffset ReadAt)
{
    public PrivilegeSnapshot? Privileges { get; init; }
    public DateTimeOffset? PrivilegesReadAt { get; init; }
    /// <summary>Non-null when the last catalog read failed; the attached privileges are the last successful snapshot.</summary>
    public string? PrivilegesProblem { get; init; }
}

/// <summary>Thrown when the connecting role is a superuser and therefore not an acceptable observer.</summary>
public sealed class SuperuserObserverException(string message) : InvalidOperationException(message);

public sealed class PostgresSource(SslMode sslMode)
{
    internal async Task<NpgsqlConnection> OpenAsync(ConnectionProfile profile, CancellationToken ct)
    {
        var options = new NpgsqlConnectionStringBuilder
        {
            Host = profile.Host, Port = profile.Port, Database = profile.Database, Username = profile.User,
            Password = profile.Password, SslMode = sslMode, Timeout = 4, CommandTimeout = 6, Pooling = false,
            ApplicationName = "postgres-auditor", GssEncryptionMode = GssEncryptionMode.Disable, Options = "-c default_transaction_read_only=on"
        };
        var connection = new NpgsqlConnection(options.ConnectionString);
        try { await connection.OpenAsync(ct); return connection; }
        catch { await connection.DisposeAsync(); throw; }
    }

    public async Task ProbeAsync(ConnectionProfile profile, CancellationToken ct)
    {
        await using var connection = await OpenAsync(profile, ct);
        await using var command = new NpgsqlCommand("SELECT NOT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user", connection);
        if (await command.ExecuteScalarAsync(ct) is not true)
            throw new SuperuserObserverException("Use a non-superuser observer account.");
    }

    internal static async Task<PostgresSnapshot> ReadSessionsAsync(NpgsqlConnection connection, CancellationToken ct)
    {
        await using var transaction = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, ct);
        var sessions = new List<SessionSnapshot>();
        // The query text is never returned: pg_stat_activity can expose SQL containing credentials.
        const string sessionSql = """
            SELECT pid, backend_start, usename, datname, client_addr, state,
                   CASE WHEN query IS NULL OR query = '<insufficient privilege>' THEN 'Недоступно'
                        WHEN query = '' THEN 'Нет описания'
                        WHEN state = 'active' THEN 'Выполняет запрос'
                        ELSE 'Доступен предыдущий запрос (текст скрыт)' END, application_name
            FROM pg_catalog.pg_stat_activity
            WHERE backend_type = 'client backend' AND pid <> pg_catalog.pg_backend_pid() AND backend_start IS NOT NULL
            ORDER BY backend_start, pid
            """;
        await using (var command = new NpgsqlCommand(sessionSql, connection, transaction))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
                sessions.Add(new(reader.GetInt32(0), reader.GetFieldValue<DateTimeOffset>(1), Text(reader, 2), Text(reader, 3),
                    reader.IsDBNull(4) ? null : reader.GetFieldValue<IPAddress>(4), Text(reader, 5), reader.GetString(6))
                {
                    ApplicationName = PostgresApplicationName.CompactLabelOrNull(Text(reader, 7))
                });
        }

        const string coverageSql = """
            SELECT pg_catalog.pg_has_role(current_user, 'pg_read_all_stats', 'USAGE') AND current_setting('track_activities') = 'on',
                   current_setting('log_destination', true), current_setting('log_connections', true),
                   current_setting('log_disconnections', true), current_setting('pgaudit.log', true),
                   EXISTS (SELECT 1 FROM pg_catalog.pg_extension WHERE extname = 'pgaudit'),
                   current_setting('log_statement', true)
            """;
        PostgresCoverage coverage;
        await using (var command = new NpgsqlCommand(coverageSql, connection, transaction))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            await reader.ReadAsync(ct);
            coverage = EvaluateCoverage(reader.GetBoolean(0), Text(reader, 1), Text(reader, 2), Text(reader, 3),
                Text(reader, 4), reader.GetBoolean(5), Text(reader, 6));
        }
        return new(sessions, coverage, DateTimeOffset.UtcNow);
    }

    // Expects raw current_setting() values so the observed settings stay verifiable without a live server.
    internal static PostgresCoverage EvaluateCoverage(bool fullStatistics, string? logDestination, string? logConnections,
        string? logDisconnections, string? pgauditLog, bool pgauditInstalled, string? logStatement)
    {
        var destination = Options(logDestination);
        var connections = Options(logConnections);
        var audit = Options(pgauditLog);
        var statement = (Options(logStatement).FirstOrDefault() ?? "").ToLowerInvariant();
        return new(fullStatistics)
        {
            LogStatementObserved = string.IsNullOrEmpty(statement) ? null : statement,
            AuditSettingsObserved = destination.Contains("jsonlog") &&
                (connections.Contains("all") || new[] { "receipt", "authentication", "authorization" }.All(connections.Contains)) &&
                logDisconnections == "on" && pgauditInstalled &&
                (audit.Contains("all") || new[] { "ddl", "role", "write" }.All(audit.Contains)) &&
                statement is "all" or "mod" ? true : null
        };
    }

    /// <summary>Reads the role/object catalog in its own repeatable-read transaction, independently of session polls.</summary>
    internal static async Task<PrivilegeSnapshot> ReadPrivilegesAsync(NpgsqlConnection connection, CancellationToken ct)
    {
        await using var transaction = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, ct);
        return await PrivilegeSource.ReadAsync(connection, transaction, ct);
    }

    internal static string? Text(NpgsqlDataReader reader, int ordinal) => reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);
    private static HashSet<string> Options(string? value) => (value ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
}
