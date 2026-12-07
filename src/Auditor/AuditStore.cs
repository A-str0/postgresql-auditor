using System.Net;
using Microsoft.Data.Sqlite;

namespace Auditor;

public sealed class AuditStore(string path)
{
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
                        command.CommandText = """
                            PRAGMA journal_mode=WAL;
                            CREATE TABLE IF NOT EXISTS cursors (source_key TEXT PRIMARY KEY, next_ns INTEGER NOT NULL);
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
                        initialized = true;
                    }
                }
                finally { initialize.Release(); }
            }
            return connection;
        }
        catch { await connection.DisposeAsync(); throw; }
    }

    public async Task<long?> ReadCursorAsync(string scope, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT next_ns FROM cursors WHERE source_key = $scope";
        Add(command, "$scope", scope);
        return (long?)await command.ExecuteScalarAsync(ct);
    }

    public async Task SaveBatchAsync(string scope, long cursor, IReadOnlyList<NormalizedAuditRecord> events, CancellationToken ct)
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
                INSERT INTO events (id, source_key, time_ns, kind, role, database_name, client, session_id, command, object_name, classification)
                VALUES ($id, $scope, $time, $kind, $role, $database, $client, $session, $command, $object, $classification)
                ON CONFLICT(id) DO NOTHING
                """;
            Add(command, "$scope", scope);
            var names = new[] { "$id", "$time", "$kind", "$role", "$database", "$client", "$session", "$command", "$object", "$classification" };
            var values = names.Select(name => Add(command, name, null)).ToArray();
            foreach (var record in events)
            {
                ct.ThrowIfCancellationRequested();
                var item = record.Event;
                object?[] row = [item.Id, item.TimestampNs, (int)item.Kind, item.Role, item.Database, item.Client?.ToString(), item.SessionId, item.Command, item.ObjectName, item.Classification];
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
        }
        ct.ThrowIfCancellationRequested();
        transaction.Commit();
    }

    public async Task<IReadOnlyList<AuditEvent>> ReadEventsAsync(string scope, string database, string? id, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, time_ns, kind, role, database_name, client, session_id, command, object_name, classification
            FROM events WHERE source_key = $scope AND database_name = $database AND ($id IS NULL OR id = $id)
            ORDER BY time_ns DESC, id DESC LIMIT 200
            """;
        Add(command, "$scope", scope); Add(command, "$database", database); Add(command, "$id", id);
        var events = new List<AuditEvent>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            events.Add(ReadEvent(reader));
        return events;
    }

    public async Task<IReadOnlyList<AuditWarning>> ReadWarningsAsync(string scope, string database, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT e.id, e.time_ns, e.kind, e.role, e.database_name, e.client, e.session_id, e.command, e.object_name, e.classification, w.rule, w.reason
            FROM events e JOIN warnings w ON w.event_id = e.id WHERE e.source_key = $scope AND e.database_name = $database
            ORDER BY e.time_ns DESC, e.id DESC, w.rule LIMIT 200
            """;
        Add(command, "$scope", scope); Add(command, "$database", database);
        var warnings = new List<AuditWarning>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) warnings.Add(new(ReadEvent(reader), reader.GetString(10), reader.GetString(11)));
        return warnings;
    }

    private static AuditEvent ReadEvent(SqliteDataReader reader) => new(reader.GetString(0), reader.GetInt64(1), (AuditEventKind)reader.GetInt32(2),
        Text(reader, 3), reader.GetString(4), IPAddress.TryParse(Text(reader, 5), out var ip) ? ip : null,
        Text(reader, 6), Text(reader, 7), Text(reader, 8), Text(reader, 9));

    private static string? Text(SqliteDataReader reader, int index) => reader.IsDBNull(index) ? null : reader.GetString(index);
    private static SqliteParameter Add(SqliteCommand command, string name, object? value) => command.Parameters.AddWithValue(name, value ?? DBNull.Value);
}
