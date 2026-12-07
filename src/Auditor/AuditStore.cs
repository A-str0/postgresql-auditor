using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace Auditor;

public sealed record AuditRetention(int MaxAgeDays, int MaxEvents)
{
    public static AuditRetention Default { get; } = new(30, 100_000);
}

public sealed record AuditPage<T>(IReadOnlyList<T> Items, bool HasNext)
{
    public const int Size = 50;
}

public sealed record AuditWarningGroup(AuditWarning Latest, int Count, long FirstTimestampNs)
{
    public DateTimeOffset FirstOccurredAt => DateTimeOffset.UnixEpoch.AddTicks(FirstTimestampNs / 100);
}

public sealed record AuditWarningFilter(string? Rule = null, string? Role = null, IPAddress? Client = null, long? SinceNs = null, bool ExactGroup = false, long? UntilNs = null, string? Query = null, bool Focus = false);

internal sealed record AuditHistoryCursor(long NextNs, long? LastRejectedAuditNs);

public sealed class AuditStore(string path, AuditRetention? retention = null, TimeProvider? clock = null)
{
    private readonly AuditRetention limits = ValidateRetention(retention ?? AuditRetention.Default);
    private readonly TimeProvider timeProvider = clock ?? TimeProvider.System;

    private static AuditRetention ValidateRetention(AuditRetention limits) =>
        limits is { MaxAgeDays: >= 1 and <= 365, MaxEvents: >= 1 and <= 1_000_000 }
            ? limits : throw new ArgumentOutOfRangeException(nameof(limits), "Retention requires 1–365 days and 1–1000000 events.");

    private readonly string fullPath = Path.GetFullPath(path);
    private readonly SemaphoreSlim initialize = new(1);
    private volatile bool initialized;

    private async Task<SqliteConnection> OpenAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = fullPath, Pooling = false, ForeignKeys = true, DefaultTimeout = 4
        }.ToString());
        try
        {
            await connection.OpenAsync(ct);
            if (!initialized)
            {
                await initialize.WaitAsync(ct);
                try
                {
                    if (!initialized)
                    {
                        using var command = connection.CreateCommand();
                        command.CommandText = "PRAGMA journal_mode=WAL";
                        await command.ExecuteNonQueryAsync(ct);
                        using var transaction = connection.BeginTransaction();
                        command.Transaction = transaction;
                        command.CommandText = """
                            CREATE TABLE IF NOT EXISTS cursors (source_key TEXT PRIMARY KEY, next_ns INTEGER NOT NULL);
                            CREATE TABLE IF NOT EXISTS history_coverage (source_key TEXT PRIMARY KEY, last_rejected_audit_ns INTEGER NOT NULL);
                            CREATE TABLE IF NOT EXISTS events (
                                id TEXT PRIMARY KEY, source_key TEXT NOT NULL, time_ns INTEGER NOT NULL, kind INTEGER NOT NULL,
                                role TEXT, database_name TEXT NOT NULL, client TEXT, session_id TEXT, command TEXT, object_name TEXT, classification TEXT
                            );
                            CREATE TABLE IF NOT EXISTS warnings (
                                event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE, rule TEXT NOT NULL,
                                reason TEXT NOT NULL, PRIMARY KEY (event_id, rule)
                            );
                            CREATE INDEX IF NOT EXISTS events_target_time ON events (source_key, database_name, time_ns DESC, id DESC);
                            """;
                        await command.ExecuteNonQueryAsync(ct);
                        foreach (var column in new[] { "session_key", "application_name", "pgaudit_class" })
                        {
                            command.CommandText = $"SELECT count(*) FROM pragma_table_info('events') WHERE name = '{column}'";
                            if ((long)(await command.ExecuteScalarAsync(ct))! != 0) continue;
                            command.CommandText = $"ALTER TABLE events ADD COLUMN {column} TEXT";
                            await command.ExecuteNonQueryAsync(ct);
                        }
                        command.CommandText = """
                            CREATE INDEX IF NOT EXISTS events_target_session ON events (source_key, database_name, session_key, time_ns DESC, id DESC)
                                WHERE session_key IS NOT NULL;
                            CREATE INDEX IF NOT EXISTS events_retention_order ON events (time_ns DESC, id DESC);
                            """;
                        await command.ExecuteNonQueryAsync(ct);
                        transaction.Commit();
                        initialized = true;
                    }
                }
                finally { initialize.Release(); }
            }
            return connection;
        }
        catch { await connection.DisposeAsync(); throw; }
    }

    public async Task<long?> ReadCursorAsync(string scope, CancellationToken ct) => (await ReadHistoryCursorAsync(scope, ct))?.NextNs;

    internal async Task<AuditHistoryCursor?> ReadHistoryCursorAsync(string scope, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT cursors.next_ns, history_coverage.last_rejected_audit_ns
            FROM cursors LEFT JOIN history_coverage USING (source_key) WHERE cursors.source_key = $scope
            """;
        Add(command, "$scope", scope);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? new(reader.GetInt64(0), reader.IsDBNull(1) ? null : reader.GetInt64(1)) : null;
    }

    public async Task SaveBatchAsync(string scope, long cursor, IReadOnlyList<NormalizedAuditRecord> events, CancellationToken ct,
        long? rejectedAuditNs = null)
    {
        await using var connection = await OpenAsync(ct);
        using var transaction = connection.BeginTransaction();
        using (var warning = connection.CreateCommand())
        using (var command = connection.CreateCommand())
        {
            warning.Transaction = transaction;
            warning.CommandText = "INSERT INTO warnings (event_id, rule, reason) VALUES ($id, $rule, $reason) ON CONFLICT(event_id, rule) DO NOTHING";
            var eventId = Add(warning, "$id", null);
            var warningRule = Add(warning, "$rule", null);
            var warningReason = Add(warning, "$reason", null);
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO events (id, source_key, time_ns, kind, role, database_name, client, session_id, command, object_name, classification, session_key, application_name, pgaudit_class)
                VALUES ($id, $scope, $time, $kind, $role, $database, $client, $session, $command, $object, $classification, $sessionKey, $application, $auditClass)
                ON CONFLICT(id) DO UPDATE SET
                    session_key = COALESCE(events.session_key, excluded.session_key),
                    application_name = COALESCE(events.application_name, excluded.application_name),
                    pgaudit_class = COALESCE(events.pgaudit_class, excluded.pgaudit_class)
                WHERE (events.session_key IS NULL AND excluded.session_key IS NOT NULL)
                    OR (events.application_name IS NULL AND excluded.application_name IS NOT NULL)
                    OR (events.pgaudit_class IS NULL AND excluded.pgaudit_class IS NOT NULL)
                """;
            Add(command, "$scope", scope);
            var names = new[] { "$id", "$time", "$kind", "$role", "$database", "$client", "$session", "$command", "$object", "$classification", "$sessionKey", "$application", "$auditClass" };
            var values = names.Select(name => Add(command, name, null)).ToArray();
            foreach (var record in events)
            {
                ct.ThrowIfCancellationRequested();
                var item = record.Event;
                object?[] row = [item.Id, item.TimestampNs, (int)item.Kind, item.Role, item.Database, item.Client?.ToString(), item.SessionId, item.Command, item.ObjectName, item.Classification, item.SessionKey, item.ApplicationName, item.PgAuditClass];
                for (var i = 0; i < row.Length; i++) values[i].Value = row[i] ?? DBNull.Value;
                await command.ExecuteNonQueryAsync(ct);
                eventId.Value = item.Id;
                foreach (var w in record.Warnings)
                {
                    warningRule.Value = w.Rule;
                    warningReason.Value = w.Reason;
                    await warning.ExecuteNonQueryAsync(ct);
                }
            }
        }
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO cursors (source_key, next_ns) VALUES ($scope, $cursor)
                ON CONFLICT(source_key) DO UPDATE SET next_ns = MAX(next_ns, excluded.next_ns)
                """;
            Add(command, "$scope", scope);
            Add(command, "$cursor", cursor);
            await command.ExecuteNonQueryAsync(ct);
            if (rejectedAuditNs is { } ns)
            {
                command.CommandText = """
                    INSERT INTO history_coverage (source_key, last_rejected_audit_ns) VALUES ($scope, $rejected)
                    ON CONFLICT(source_key) DO UPDATE SET last_rejected_audit_ns = MAX(last_rejected_audit_ns, excluded.last_rejected_audit_ns)
                    """;
                Add(command, "$rejected", ns);
                await command.ExecuteNonQueryAsync(ct);
            }
        }
        await PruneAsync(connection, transaction, ct);
        ct.ThrowIfCancellationRequested();
        transaction.Commit();
    }

    public async Task PruneAsync(CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var transaction = connection.BeginTransaction();
        await PruneAsync(connection, transaction, ct);
        ct.ThrowIfCancellationRequested();
        transaction.Commit();
    }

    private async Task PruneAsync(SqliteConnection connection, SqliteTransaction transaction, CancellationToken ct)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            DELETE FROM events WHERE time_ns < $cutoff;
            DELETE FROM events WHERE (time_ns, id) < (
                SELECT time_ns, id FROM events ORDER BY time_ns DESC, id DESC LIMIT 1 OFFSET $last
            );
            """;
        var cutoff = timeProvider.GetUtcNow().AddDays(-limits.MaxAgeDays);
        Add(command, "$cutoff", (cutoff.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100);
        Add(command, "$last", limits.MaxEvents - 1);
        await command.ExecuteNonQueryAsync(ct);
    }

    public async Task<AuditPage<AuditEvent>> ReadEventsAsync(string scope, string database, string? id, CancellationToken ct,
        int page = 1, string? sessionKey = null, AuditEventKind? kind = null, bool hideRoutine = false)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, time_ns, kind, role, database_name, client, session_id, command, object_name, classification, application_name, pgaudit_class
            FROM events WHERE source_key = $scope AND database_name = $database
            """;
        if (id is not null) { command.CommandText += " AND id = $id"; Add(command, "$id", id); }
        if (sessionKey is not null) { command.CommandText += " AND session_key = $session"; Add(command, "$session", sessionKey); }
        if (kind is not null) { command.CommandText += " AND kind = $kind"; Add(command, "$kind", (int)kind.Value); }
        if (hideRoutine && id is null && sessionKey is null && kind is null)
        {
            command.CommandText += " AND kind NOT IN ($connect, $disconnect)";
            Add(command, "$connect", (int)AuditEventKind.Connection);
            Add(command, "$disconnect", (int)AuditEventKind.Disconnection);
        }
        command.CommandText += " ORDER BY time_ns DESC, id DESC LIMIT $limit OFFSET $offset";
        Add(command, "$scope", scope); Add(command, "$database", database);
        AddPage<AuditEvent>(command, id is null ? page : 1);
        var events = new List<AuditEvent>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            events.Add(ReadEvent(reader));
        return AsPage(events);
    }

    public async Task<AuditPage<AuditWarning>> ReadWarningsAsync(string scope, string database, CancellationToken ct, int page = 1,
        AuditWarningFilter? filter = null)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = WarningRows + " " + WarningTarget + FilterWarnings(command, filter)
            + " ORDER BY e.time_ns DESC, e.id DESC, w.rule LIMIT $limit OFFSET $offset";
        Add(command, "$scope", scope); Add(command, "$database", database);
        AddPage<AuditWarning>(command, page);
        return AsPage(await ReadWarningRowsAsync(command, ct));
    }

    public async Task<AuditPage<AuditWarningGroup>> ReadWarningGroupsAsync(string scope, string database, AuditWarningFilter filter,
        CancellationToken ct, int page = 1)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = "WITH ranked AS (" + WarningRows + """
            , count(*) OVER warning_group AS event_count, min(e.time_ns) OVER warning_group AS first_ns,
              row_number() OVER (warning_group ORDER BY e.time_ns DESC, e.id DESC) AS rank_in_group
            """ + " " + WarningTarget + FilterWarnings(command, filter) + """
             WINDOW warning_group AS (PARTITION BY w.rule, e.role, e.client)
            ) SELECT * FROM ranked WHERE rank_in_group = 1
            ORDER BY time_ns DESC, id DESC, rule LIMIT $limit OFFSET $offset
            """;
        Add(command, "$scope", scope); Add(command, "$database", database);
        AddPage<AuditWarningGroup>(command, page);
        var groups = new List<AuditWarningGroup>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            groups.Add(new(new(ReadEvent(reader), reader.GetString(12), reader.GetString(13)), reader.GetInt32(14), reader.GetInt64(15)));
        return AsPage(groups);
    }

    private static string FilterWarnings(SqliteCommand command, AuditWarningFilter? filter)
    {
        if (filter is null) return "";
        var where = "";
        if (filter.Rule is not null) { where += " AND w.rule = $rule"; Add(command, "$rule", filter.Rule); }
        if (filter.Role is not null || filter.ExactGroup) { where += " AND e.role IS $role"; Add(command, "$role", filter.Role); }
        if (filter.ExactGroup) { where += " AND e.client IS $client"; Add(command, "$client", filter.Client?.ToString()); }
        if (filter.SinceNs is { } since) { where += " AND e.time_ns >= $since"; Add(command, "$since", since); }
        if (filter.UntilNs is { } until) { where += " AND e.time_ns < $until"; Add(command, "$until", until); }
        if (!string.IsNullOrEmpty(filter.Query))
        {
            // SQLite's built-in case conversion does not cover Cyrillic.
            command.Connection!.CreateFunction<string?, string>("audit_fold", text => text?.ToUpperInvariant() ?? "", isDeterministic: true);
            Add(command, "$query", filter.Query.ToUpperInvariant());
            Add(command, "$matchedRules", JsonSerializer.Serialize(AuditRules.Catalog
                .Where(rule => rule.Label.Contains(filter.Query, StringComparison.OrdinalIgnoreCase)).Select(rule => rule.Code)));
            where += """
                 AND (instr(audit_fold(w.rule), $query) > 0 OR w.rule IN (SELECT value FROM json_each($matchedRules))
                      OR instr(audit_fold(w.reason), $query) > 0 OR instr(audit_fold(e.role), $query) > 0
                      OR instr(audit_fold(e.client), $query) > 0 OR instr(audit_fold(e.command), $query) > 0
                      OR instr(audit_fold(e.object_name), $query) > 0 OR instr(audit_fold(e.application_name), $query) > 0)
                """;
        }
        if (filter.Focus)
        {
            where += " AND NOT (w.rule = $addressRule AND e.kind = $successfulConnection)";
            Add(command, "$addressRule", AuditRules.UnknownAddress);
            Add(command, "$successfulConnection", (int)AuditEventKind.Connection);
        }
        return where;
    }

    private const string WarningRows = """
        SELECT e.id, e.time_ns, e.kind, e.role, e.database_name, e.client, e.session_id, e.command, e.object_name, e.classification, e.application_name, e.pgaudit_class, w.rule, w.reason
        """;
    private const string WarningTarget = """
        FROM events e JOIN warnings w ON w.event_id = e.id WHERE e.source_key = $scope AND e.database_name = $database
        """;

    private static async Task<List<AuditWarning>> ReadWarningRowsAsync(SqliteCommand command, CancellationToken ct)
    {
        var warnings = new List<AuditWarning>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) warnings.Add(new(ReadEvent(reader), reader.GetString(12), reader.GetString(13)));
        return warnings;
    }

    public async Task<AuditDashboard> ReadDashboardAsync(string scope, string database, AuditDashboardWindow window, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var transaction = connection.BeginTransaction(deferred: true);
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        Add(command, "$scope", scope);
        command.CommandText = "SELECT next_ns FROM cursors WHERE source_key = $scope";
        var cursor = (long?)await command.ExecuteScalarAsync(ct);
        Add(command, "$database", database);
        Add(command, "$start", AuditDashboardWindow.Nanoseconds(window.Start));
        Add(command, "$end", AuditDashboardWindow.Nanoseconds(window.End));
        Add(command, "$width", window.BucketWidth.Ticks * 100);
        Add(command, "$connection", (int)AuditEventKind.Connection);
        Add(command, "$disconnection", (int)AuditEventKind.Disconnection);
        Add(command, "$loginFailure", (int)AuditEventKind.LoginFailure);
        Add(command, "$statement", (int)AuditEventKind.Statement);
        command.CommandText = """
            SELECT (e.time_ns - $start) / $width AS bucket,
                   sum(e.kind = $connection), sum(e.kind = $disconnection),
                   sum(e.kind = $loginFailure), sum(e.kind = $statement),
                   sum(e.kind = $statement AND EXISTS (SELECT 1 FROM warnings WHERE event_id = e.id)),
                   sum((SELECT count(*) FROM warnings WHERE event_id = e.id))
            FROM events e WHERE e.source_key = $scope AND e.database_name = $database
                AND e.time_ns >= $start AND e.time_ns < $end
            GROUP BY bucket
            """;
        var buckets = new AuditBucket[AuditDashboardWindow.BucketCount];
        await using (var reader = await command.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
                buckets[reader.GetInt32(0)] = new(reader.GetInt32(1), reader.GetInt32(2), reader.GetInt32(3), reader.GetInt32(4), reader.GetInt32(5), reader.GetInt32(6));

        command.CommandText = WarningRows + " " + WarningTarget + FilterWarnings(command, new(Focus: true)) + """
             AND e.time_ns >= $start AND e.time_ns < $end
             ORDER BY e.time_ns DESC, e.id DESC, w.rule LIMIT 5
            """;
        var recent = await ReadWarningRowsAsync(command, ct);
        command.CommandText = """
            SELECT role, sum(pgaudit_class = 'DDL'), sum(pgaudit_class = 'WRITE')
            FROM events WHERE source_key = $scope AND database_name = $database
              AND time_ns >= $start AND time_ns < $end AND kind = $statement
              AND role IS NOT NULL AND pgaudit_class IN ('DDL', 'WRITE')
            GROUP BY role ORDER BY count(*) DESC, role LIMIT 10
            """;
        var topRoles = new List<AuditRoleActivity>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
                topRoles.Add(new(reader.GetString(0), reader.GetInt32(1), reader.GetInt32(2)));
        transaction.Commit();
        return new(buckets, cursor is { } ns ? DateTimeOffset.UnixEpoch.AddTicks(ns / 100) : null, recent, topRoles);
    }

    public async Task<IReadOnlySet<string>> FindSessionsAsync(string scope, string database, IReadOnlyList<string> keys, CancellationToken ct)
    {
        var found = new HashSet<string>(StringComparer.Ordinal);
        if (keys.Count == 0) return found;
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT k.value FROM json_each($keys) k WHERE EXISTS (
                SELECT 1 FROM events WHERE source_key = $scope AND database_name = $database AND session_key = k.value
            )
            """;
        Add(command, "$scope", scope); Add(command, "$database", database); Add(command, "$keys", JsonSerializer.Serialize(keys));
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) found.Add(reader.GetString(0));
        return found;
    }

    private static void AddPage<T>(SqliteCommand command, int page)
    {
        Add(command, "$limit", AuditPage<T>.Size + 1);
        Add(command, "$offset", (Math.Max(1, page) - 1L) * AuditPage<T>.Size);
    }

    private static AuditPage<T> AsPage<T>(List<T> rows)
    {
        var hasNext = rows.Count > AuditPage<T>.Size;
        if (hasNext) rows.RemoveAt(rows.Count - 1);
        return new(rows, hasNext);
    }

    private static AuditEvent ReadEvent(SqliteDataReader reader) => new(reader.GetString(0), reader.GetInt64(1), (AuditEventKind)reader.GetInt32(2),
        Text(reader, 3), reader.GetString(4), IPAddress.TryParse(Text(reader, 5), out var ip) ? ip : null,
        Text(reader, 6), Text(reader, 7), Text(reader, 8), Text(reader, 9))
        { ApplicationName = Text(reader, 10), PgAuditClass = Text(reader, 11) };

    private static string? Text(SqliteDataReader reader, int index) => reader.IsDBNull(index) ? null : reader.GetString(index);
    private static SqliteParameter Add(SqliteCommand command, string name, object? value) => command.Parameters.AddWithValue(name, value ?? DBNull.Value);
}
