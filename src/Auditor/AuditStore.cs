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

public sealed record AuditWarningFilter(string? Rule = null, long? SinceNs = null, long? UntilNs = null,
    string? Query = null, bool Focus = false);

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
                            CREATE TABLE IF NOT EXISTS rule_overrides (rule_code TEXT PRIMARY KEY, disabled INTEGER NOT NULL);
                            CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                            CREATE TABLE IF NOT EXISTS events (
                                id TEXT PRIMARY KEY, source_key TEXT NOT NULL, time_ns INTEGER NOT NULL, kind INTEGER NOT NULL,
                                role TEXT, database_name TEXT NOT NULL, client TEXT, session_id TEXT, command TEXT, object_name TEXT, classification TEXT
                            );
                            CREATE TABLE IF NOT EXISTS warnings (
                                event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE, rule TEXT NOT NULL,
                                reason TEXT NOT NULL, PRIMARY KEY (event_id, rule)
                            );
                            CREATE TABLE IF NOT EXISTS rules (
                                id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL, severity TEXT NOT NULL,
                                active INTEGER NOT NULL, archived INTEGER NOT NULL, version INTEGER NOT NULL,
                                created_ns INTEGER NOT NULL, updated_ns INTEGER NOT NULL, last_fired_ns INTEGER
                            );
                            CREATE TABLE IF NOT EXISTS rule_versions (
                                rule_id TEXT NOT NULL, version INTEGER NOT NULL, mode TEXT NOT NULL, name TEXT NOT NULL,
                                severity TEXT NOT NULL, description TEXT NOT NULL, conditions_json TEXT NOT NULL,
                                created_ns INTEGER NOT NULL, PRIMARY KEY (rule_id, version)
                            );
                            CREATE INDEX IF NOT EXISTS events_target_time ON events (source_key, database_name, time_ns DESC, id DESC);
                            """;
                        await command.ExecuteNonQueryAsync(ct);
                        foreach (var column in new[] { "session_key", "application_name", "pgaudit_class", "masked_sql", "sql_mask_status",
                            "sql_fingerprint", "classification_actions", "sensitive_object" })
                        {
                            command.CommandText = $"SELECT count(*) FROM pragma_table_info('events') WHERE name = '{column}'";
                            if ((long)(await command.ExecuteScalarAsync(ct))! != 0) continue;
                            command.CommandText = $"ALTER TABLE events ADD COLUMN {column} TEXT";
                            await command.ExecuteNonQueryAsync(ct);
                        }
                        foreach (var column in new[] { "normalization_version INTEGER", "has_where INTEGER", "affected_rows INTEGER" })
                        {
                            var name = column.Split(' ')[0];
                            command.CommandText = $"SELECT count(*) FROM pragma_table_info('events') WHERE name = '{name}'";
                            if ((long)(await command.ExecuteScalarAsync(ct))! != 0) continue;
                            command.CommandText = $"ALTER TABLE events ADD COLUMN {column}";
                            await command.ExecuteNonQueryAsync(ct);
                        }
                        foreach (var column in new[] { "rule_version INTEGER", "rule_name TEXT", "severity TEXT" })
                        {
                            var name = column.Split(' ')[0];
                            command.CommandText = $"SELECT count(*) FROM pragma_table_info('warnings') WHERE name = '{name}'";
                            if ((long)(await command.ExecuteScalarAsync(ct))! != 0) continue;
                            command.CommandText = $"ALTER TABLE warnings ADD COLUMN {column}";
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
            warning.CommandText = """
                INSERT INTO warnings (event_id, rule, reason, rule_version, rule_name, severity)
                VALUES ($id, $rule, $reason, $version, $name, $severity) ON CONFLICT(event_id, rule) DO NOTHING
                """;
            var eventId = Add(warning, "$id", null);
            var warningRule = Add(warning, "$rule", null);
            var warningReason = Add(warning, "$reason", null);
            var warningVersion = Add(warning, "$version", null);
            var warningName = Add(warning, "$name", null);
            var warningSeverity = Add(warning, "$severity", null);
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO events (id, source_key, time_ns, kind, role, database_name, client, session_id, command, object_name, classification,
                    session_key, application_name, pgaudit_class, masked_sql, sql_mask_status, sql_fingerprint, normalization_version,
                    has_where, affected_rows, classification_actions, sensitive_object)
                VALUES ($id, $scope, $time, $kind, $role, $database, $client, $session, $command, $object, $classification,
                    $sessionKey, $application, $auditClass, $maskedSql, $maskStatus, $fingerprint, $normalization,
                    $hasWhere, $affectedRows, $classificationActions, $sensitiveObject)
                ON CONFLICT(id) DO UPDATE SET
                    session_key = COALESCE(events.session_key, excluded.session_key),
                    application_name = COALESCE(events.application_name, excluded.application_name),
                    pgaudit_class = COALESCE(events.pgaudit_class, excluded.pgaudit_class)
                WHERE (events.session_key IS NULL AND excluded.session_key IS NOT NULL)
                    OR (events.application_name IS NULL AND excluded.application_name IS NOT NULL)
                    OR (events.pgaudit_class IS NULL AND excluded.pgaudit_class IS NOT NULL)
                """;
            Add(command, "$scope", scope);
            var names = new[] { "$id", "$time", "$kind", "$role", "$database", "$client", "$session", "$command", "$object", "$classification",
                "$sessionKey", "$application", "$auditClass", "$maskedSql", "$maskStatus", "$fingerprint", "$normalization",
                "$hasWhere", "$affectedRows", "$classificationActions", "$sensitiveObject" };
            var values = names.Select(name => Add(command, name, null)).ToArray();
            foreach (var record in events)
            {
                ct.ThrowIfCancellationRequested();
                var item = record.Event;
                object?[] row = [item.Id, item.TimestampNs, (int)item.Kind, item.Role, item.Database, item.Client?.ToString(), item.SessionId, item.Command, item.ObjectName, item.Classification,
                    item.SessionKey, item.ApplicationName, item.PgAuditClass, item.MaskedSql, item.SqlMaskStatus, item.SqlFingerprint, item.NormalizationVersion,
                    item.HasWhere, item.AffectedRows, item.ClassificationActions, item.SensitiveObject];
                for (var i = 0; i < row.Length; i++) values[i].Value = row[i] ?? DBNull.Value;
                await command.ExecuteNonQueryAsync(ct);
                eventId.Value = item.Id;
                foreach (var w in record.Warnings)
                {
                    warningRule.Value = w.Rule;
                    warningReason.Value = w.Reason;
                    warningVersion.Value = (object?)w.Version ?? DBNull.Value;
                    warningName.Value = (object?)w.Name ?? DBNull.Value;
                    warningSeverity.Value = (object?)w.Severity ?? DBNull.Value;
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
        int page = 1, string? sessionKey = null, AuditEventKind? kind = null, bool hideRoutine = false, AuditDdlFilter? ddl = null)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, time_ns, kind, role, database_name, client, session_id, command, object_name, classification, application_name, pgaudit_class, session_key,
                masked_sql, sql_mask_status, sql_fingerprint, normalization_version, has_where, affected_rows, classification_actions, sensitive_object
            FROM events WHERE source_key = $scope AND database_name = $database
            """;
        if (id is not null) { command.CommandText += " AND id = $id"; Add(command, "$id", id); }
        if (sessionKey is not null) { command.CommandText += " AND session_key = $session"; Add(command, "$session", sessionKey); }
        if (kind is not null) { command.CommandText += " AND kind = $kind"; Add(command, "$kind", (int)kind.Value); }
        if (ddl is not null)
        {
            command.CommandText += " AND " + DdlRecordsInWindow + " AND role = $role";
            Add(command, "$role", ddl.Role);
            Add(command, "$statement", (int)AuditEventKind.Statement);
            Add(command, "$start", ddl.StartNs);
            Add(command, "$end", ddl.EndNs);
            if (ddl.Category != AuditDdlFilter.Combined)
            {
                command.CommandText += " AND pgaudit_class = $category";
                Add(command, "$category", ddl.Category);
            }
        }
        if (hideRoutine && id is null && sessionKey is null && kind is null && ddl is null)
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
        command.CommandText = WarningRows() + " " + WarningTarget + FilterWarnings(command, filter)
            + " ORDER BY e.time_ns DESC, e.id DESC, w.rule LIMIT $limit OFFSET $offset";
        Add(command, "$scope", scope); Add(command, "$database", database);
        AddPage<AuditWarning>(command, page);
        return AsPage(await ReadWarningRowsAsync(command, ct));
    }

    public async Task<AuditWarning?> ReadWarningAsync(string scope, string database, string eventId, string rule, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = WarningRows() + " " + WarningTarget + " AND e.id = $id AND w.rule = $rule";
        Add(command, "$scope", scope); Add(command, "$database", database);
        Add(command, "$id", eventId); Add(command, "$rule", rule);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? ReadWarning(reader) : null;
    }

    private static string FilterWarnings(SqliteCommand command, AuditWarningFilter? filter)
    {
        if (filter is null) return "";
        var where = "";
        if (filter.Rule is not null) { where += " AND w.rule = $rule"; Add(command, "$rule", filter.Rule); }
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
                      OR instr(audit_fold(e.client), $query) > 0
                      OR instr(audit_fold(e.object_name), $query) > 0)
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

    private static string WarningRows(string ruleName = "w.rule_name") => $"""
        SELECT e.id, e.time_ns, e.kind, e.role, e.database_name, e.client, e.session_id, e.command, e.object_name, e.classification, e.application_name, e.pgaudit_class, e.session_key,
            e.masked_sql, e.sql_mask_status, e.sql_fingerprint, e.normalization_version, e.has_where, e.affected_rows, e.classification_actions, e.sensitive_object,
            w.rule, w.reason, w.rule_version, {ruleName}, w.severity
        """;
    private const string WarningTarget = """
        FROM events e JOIN warnings w ON w.event_id = e.id WHERE e.source_key = $scope AND e.database_name = $database
        """;

    private static async Task<List<AuditWarning>> ReadWarningRowsAsync(SqliteCommand command, CancellationToken ct)
    {
        var warnings = new List<AuditWarning>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) warnings.Add(ReadWarning(reader));
        return warnings;
    }

    private static AuditWarning ReadWarning(SqliteDataReader reader) =>
        new(ReadEvent(reader), reader.GetString(21), reader.GetString(22))
        {
            RuleVersion = reader.IsDBNull(23) ? null : reader.GetInt32(23),
            RuleName = Text(reader, 24),
            Severity = Text(reader, 25)
        };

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

        command.CommandText = WarningRows("COALESCE((SELECT r.name FROM rules r WHERE r.id = w.rule), w.rule_name)")
            + " " + WarningTarget + FilterWarnings(command, new(Focus: true)) + """
             AND e.time_ns >= $start AND e.time_ns < $end
             ORDER BY e.time_ns DESC, e.id DESC, w.rule LIMIT 5
            """;
        var recent = await ReadWarningRowsAsync(command, ct);
        command.CommandText = $"""
            SELECT role, sum(pgaudit_class = 'DDL'), sum(pgaudit_class = 'WRITE')
            FROM events WHERE source_key = $scope AND database_name = $database
              AND {DdlRecordsInWindow}
            GROUP BY role ORDER BY count(*) DESC, role LIMIT 10
            """;
        var topRoles = new List<AuditRoleActivity>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
                topRoles.Add(new(reader.GetString(0), reader.GetInt32(1), reader.GetInt32(2)));
        transaction.Commit();
        return new(buckets, cursor is { } ns ? DateTimeOffset.UnixEpoch.AddTicks(ns / 100) : null, recent, topRoles);
    }

    /// <summary>Counts warnings per catalog rule code inside the half-open window. Rules without firings are absent.</summary>
    public async Task<IReadOnlyDictionary<string, int>> ReadRuleCountsAsync(string scope, string database, AuditDashboardWindow window, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT w.rule, count(*) FROM warnings w JOIN events e ON e.id = w.event_id
            WHERE e.source_key = $scope AND e.database_name = $database
              AND e.time_ns >= $start AND e.time_ns < $end
              AND w.rule IN (SELECT value FROM json_each($rules))
            GROUP BY w.rule
            """;
        Add(command, "$scope", scope); Add(command, "$database", database);
        Add(command, "$start", AuditDashboardWindow.Nanoseconds(window.Start));
        Add(command, "$end", AuditDashboardWindow.Nanoseconds(window.End));
        Add(command, "$rules", JsonSerializer.Serialize(AuditRules.Catalog.Select(rule => rule.Code)));
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) counts[reader.GetString(0)] = (int)reader.GetInt64(1);
        return counts;
    }

    private const string DdlRecordsInWindow = """
        time_ns >= $start AND time_ns < $end AND kind = $statement
        AND role IS NOT NULL AND pgaudit_class IN ('DDL', 'WRITE')
        """;

    private const string TrustedAddressesKey = "trusted_addresses";

    /// <summary>Reads persisted rule overrides. Unknown rule codes and values are ignored rather than trusted.</summary>
    public async Task<RuleSettings> ReadRuleSettingsAsync(CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT rule_code FROM rule_overrides WHERE disabled <> 0";
        var disabled = new HashSet<string>(StringComparer.Ordinal);
        await using (var reader = await command.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct))
                if (AuditRules.Catalog.Any(rule => rule.Code == reader.GetString(0)))
                    disabled.Add(reader.GetString(0));
        command.CommandText = "SELECT value FROM app_settings WHERE key = $key";
        Add(command, "$key", TrustedAddressesKey);
        var overrideText = (string?)await command.ExecuteScalarAsync(ct);
        return new(disabled, overrideText is null ? null : RuleConfiguration.TryParseAddresses(overrideText, out _, out _) ? overrideText : null);
    }

    /// <summary>
    /// Replaces the persisted rule overrides. <paramref name="trustedAddresses"/> is a normalized comma-separated
    /// list; an empty string is an explicit override that disables the address check.
    /// </summary>
    public async Task SaveRuleSettingsAsync(IReadOnlySet<string> disabledRules, string trustedAddresses, CancellationToken ct)
    {
        foreach (var code in disabledRules)
            if (!AuditRules.Catalog.Any(rule => rule.Code == code))
                throw new ArgumentOutOfRangeException(nameof(disabledRules), $"Unknown rule code: {code}.");
        if (!RuleConfiguration.TryParseAddresses(trustedAddresses, out _, out var error))
            throw new ArgumentOutOfRangeException(nameof(trustedAddresses), error);
        await using var connection = await OpenAsync(ct);
        using var transaction = connection.BeginTransaction();
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = "DELETE FROM rule_overrides";
            await command.ExecuteNonQueryAsync(ct);
            command.CommandText = "INSERT INTO rule_overrides (rule_code, disabled) VALUES ($code, 1)";
            var code = Add(command, "$code", null);
            foreach (var item in disabledRules)
            {
                code.Value = item;
                await command.ExecuteNonQueryAsync(ct);
            }
            command.CommandText = """
                INSERT INTO app_settings (key, value) VALUES ($key, $value)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """;
            Add(command, "$key", TrustedAddressesKey);
            Add(command, "$value", trustedAddresses);
            await command.ExecuteNonQueryAsync(ct);
        }
        ct.ThrowIfCancellationRequested();
        transaction.Commit();
    }

    public async Task<IReadOnlyList<RuleDefinition>> LoadRulesAsync(CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT r.id, r.name, r.description, r.severity, r.active, r.archived, r.version, r.created_ns, r.updated_ns, r.last_fired_ns, v.mode, v.conditions_json
            FROM rules r JOIN rule_versions v ON v.rule_id = r.id AND v.version = r.version
            ORDER BY r.archived, r.name
            """;
        var rules = new List<RuleDefinition>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            rules.Add(new(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.GetInt32(4) != 0, reader.GetInt32(5) != 0, reader.GetInt32(6),
                DateTimeOffset.UnixEpoch.AddTicks(reader.GetInt64(7) / 100), DateTimeOffset.UnixEpoch.AddTicks(reader.GetInt64(8) / 100),
                reader.GetString(10), ParseConditions(reader.GetString(11)))
            { LastFiredNs = reader.IsDBNull(9) ? null : reader.GetInt64(9) });
        return rules;
    }

    /// <summary>Saves a rule with optimistic concurrency: expectedVersion 0 creates the rule as version 1.</summary>
    public async Task<RuleDefinition> SaveRuleAsync(RuleDefinition rule, int expectedVersion, CancellationToken ct)
    {
        if (RuleEngine.ValidateRule(rule) is { } invalid) throw new ArgumentOutOfRangeException(nameof(rule), invalid);
        var now = timeProvider.GetUtcNow();
        await using var connection = await OpenAsync(ct);
        using var transaction = connection.BeginTransaction();
        using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = "SELECT count(*) FROM rules WHERE active <> 0 AND archived = 0 AND id <> $id";
            Add(command, "$id", rule.Id);
            var activeOthers = (long)(await command.ExecuteScalarAsync(ct))!;
            if (rule.Active && !rule.Archived && activeOthers >= RuleEngine.MaxActiveRules)
                throw new ArgumentOutOfRangeException(nameof(rule), $"активных правил не может быть больше {RuleEngine.MaxActiveRules}");
            if (expectedVersion == 0)
            {
                command.CommandText = "INSERT INTO rules (id, name, description, severity, active, archived, version, created_ns, updated_ns) VALUES ($id, $name, $desc, $sev, $active, $archived, 1, $now, $now)";
                rule = rule with { Version = 1, CreatedAt = now, UpdatedAt = now };
            }
            else
            {
                command.CommandText = """
                    UPDATE rules SET name = $name, description = $desc, severity = $sev, active = $active, archived = $archived,
                        version = version + 1, updated_ns = $now WHERE id = $id AND version = $expected
                    """;
                Add(command, "$expected", expectedVersion);
                rule = rule with { Version = expectedVersion + 1, UpdatedAt = now };
            }
            Add(command, "$name", rule.Name); Add(command, "$desc", rule.Description);
            Add(command, "$sev", rule.Severity); Add(command, "$active", rule.Active ? 1 : 0); Add(command, "$archived", rule.Archived ? 1 : 0);
            Add(command, "$now", (now.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100);
            var changed = await command.ExecuteNonQueryAsync(ct);
            if (expectedVersion != 0 && changed == 0)
                throw new RuleConflictException("правило изменилось, обновите страницу");
            command.CommandText = """
                INSERT INTO rule_versions (rule_id, version, mode, name, severity, description, conditions_json, created_ns)
                VALUES ($id, $version, $mode, $name, $sev, $desc, $conditions, $now)
                """;
            Add(command, "$version", rule.Version); Add(command, "$mode", rule.Mode);
            Add(command, "$conditions", JsonSerializer.Serialize(rule.Conditions.Select(c => new ConditionDto((int)c.Field, (int)c.Operator, c.ValueJson))));
            await command.ExecuteNonQueryAsync(ct);
        }
        ct.ThrowIfCancellationRequested();
        transaction.Commit();
        return rule;
    }

    /// <summary>Seeds the five template rules once, when the rules table is still empty.</summary>
    public async Task<bool> SeedDefaultRulesAsync(IEnumerable<RuleDefinition> templates, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using (var command = connection.CreateCommand())
        {
            command.CommandText = "SELECT count(*) FROM rules";
            if ((long)(await command.ExecuteScalarAsync(ct))! != 0) return false;
        }
        foreach (var template in templates)
            await SaveRuleAsync(template with { Version = 0 }, 0, ct);
        return true;
    }

    public async Task<IReadOnlyList<AuditEvent>> ReadRuleCheckEventsAsync(string scope, string database, long startNs, long endNs, int limit, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, time_ns, kind, role, database_name, client, session_id, command, object_name, classification, application_name, pgaudit_class, session_key,
                masked_sql, sql_mask_status, sql_fingerprint, normalization_version, has_where, affected_rows, classification_actions, sensitive_object
            FROM events WHERE source_key = $scope AND database_name = $database AND time_ns >= $start AND time_ns < $end
            ORDER BY time_ns DESC, id DESC LIMIT $limit
            """;
        Add(command, "$scope", scope); Add(command, "$database", database);
        Add(command, "$start", startNs); Add(command, "$end", endNs); Add(command, "$limit", limit);
        var events = new List<AuditEvent>();
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct)) events.Add(ReadEvent(reader));
        return events;
    }

    public async Task TouchRuleFiredAsync(IReadOnlyCollection<string> ruleIds, long timestampNs, CancellationToken ct)
    {
        if (ruleIds.Count == 0) return;
        await using var connection = await OpenAsync(ct);
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE rules SET last_fired_ns = MAX(COALESCE(last_fired_ns, 0), $time) WHERE id IN (SELECT value FROM json_each($ids))";
        Add(command, "$ids", JsonSerializer.Serialize(ruleIds));
        Add(command, "$time", timestampNs);
        await command.ExecuteNonQueryAsync(ct);
    }

    private static IReadOnlyList<RuleCondition> ParseConditions(string json)
    {
        try
        {
            var dto = JsonSerializer.Deserialize<List<ConditionDto>>(json) ?? [];
            return dto.Select(item => new RuleCondition((RuleField)item.Field, (RuleOperator)item.Operator, item.Value)).ToArray();
        }
        catch (JsonException) { return []; }
    }

    private sealed record ConditionDto(int Field, int Operator, string Value);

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
    {
        ApplicationName = Text(reader, 10), PgAuditClass = Text(reader, 11), SessionKey = Text(reader, 12),
        MaskedSql = Text(reader, 13), SqlMaskStatus = Text(reader, 14), SqlFingerprint = Text(reader, 15),
        NormalizationVersion = reader.IsDBNull(16) ? null : reader.GetInt32(16),
        HasWhere = reader.IsDBNull(17) ? null : reader.GetInt32(17) != 0,
        AffectedRows = reader.IsDBNull(18) ? null : reader.GetInt64(18),
        ClassificationActions = Text(reader, 19),
        SensitiveObject = reader.IsDBNull(20) ? null : reader.GetInt32(20) != 0
    };

    private static string? Text(SqliteDataReader reader, int index) => reader.IsDBNull(index) ? null : reader.GetString(index);
    private static SqliteParameter Add(SqliteCommand command, string name, object? value) => command.Parameters.AddWithValue(name, value ?? DBNull.Value);
}
