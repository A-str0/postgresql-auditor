namespace Auditor;

public sealed record HistoryWindow(long MaxSpanNs, long OverlapNs, long DelayNs, long InitialLookbackNs, int Limit, int MaxQueries, long MinSpanNs = 1)
{
    private const long Second = 1_000_000_000;
    public static HistoryWindow Default { get; } = new(60 * Second, 30 * Second, 2 * Second, 300 * Second, 250, 64, Second);
}

public sealed record HistoryReadResult(string Status, string? Detail = null, bool CatchingUp = false, bool ReadSucceeded = false);

public sealed class HistoryPoller(ILogSource source, AuditStore store, string scope, string database, HistoryWindow window,
    Func<long> clock, Func<CancellationToken, Task<IReadOnlyList<RuleDefinition>>> rulesFactory,
    IReadOnlySet<string> sensitiveObjects)
{
    private long spanNs = window.MaxSpanNs;
    private long? initialStart;

    public async Task<HistoryReadResult> RunOnceAsync(CancellationToken ct, TimeSpan? queryTimeout = null)
    {
        // Active rules are cheap to read from SQLite and apply as one snapshot per batch.
        IReadOnlyList<RuleDefinition> rules;
        try { rules = await rulesFactory(ct); }
        catch (Exception) when (!ct.IsCancellationRequested) { return StorageError(); }
        var through = clock() - window.DelayNs;
        AuditHistoryCursor? cursor;
        try { cursor = await store.ReadHistoryCursorAsync(scope, ct); }
        catch (Exception) when (!ct.IsCancellationRequested) { return StorageError(); }
        var next = Math.Min(cursor?.NextNs ?? (initialStart ??= through - window.InitialLookbackNs), through);
        var start = cursor is not null ? next - window.OverlapNs : next;
        var end = Math.Min(next + spanNs, through);
        var entries = new List<LogEntry>();
        var queries = 0;
        var readFrom = start;
        var readTo = end;
        var rejected = cursor?.LastRejectedAuditNs;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (queryTimeout is { } timeout) budget.CancelAfter(timeout);

        string? CoverageDetail() => rejected is { } ns
            ? FormattableString.Invariant($"история читается не полностью: запись pgAudit не распознана (последнее обнаружение {DateTimeOffset.UnixEpoch.AddTicks(ns / 100):dd.MM HH:mm})")
            : null;
        string WithCoverage(string detail) => CoverageDetail() is { } coverage ? $"{detail} {coverage}" : detail;

        HistoryReadResult Blocked(string status, string reason, bool reduceSpan = false)
        {
            var smaller = Math.Max(window.MinSpanNs, (end - next) / 2);
            var reduced = reduceSpan && smaller < end - next;
            if (reduced) spanNs = smaller;
            var retry = " позиция чтения не изменена" + (reduced ? ", следующая попытка с меньшим окном" : "");
            return new(status, WithCoverage(FormattableString.Invariant($"интервал Loki [{readFrom}, {readTo}) нс: {reason},{retry}")));
        }

        async Task<bool> ReadAsync(long from, long to)
        {
            if (from >= to) return true;
            (readFrom, readTo) = (from, to);
            if (++queries > window.MaxQueries) return false;
            var batch = await source.QueryAsync(from, to, window.Limit, budget.Token);
            if (batch.Any(e => e.TimestampNs < from || e.TimestampNs >= to))
                throw new InvalidDataException("Loki returned entries outside the requested window.");
            if (batch.Count < window.Limit)
            {
                entries.AddRange(batch);
                return true;
            }
            // Loki query_range selects [start, end). Only a fully drained window can advance the cursor.
            if (to - from <= 1) return false;
            var middle = from + (to - from) / 2;
            return await ReadAsync(from, middle) && await ReadAsync(middle, to);
        }

        try
        {
            if (!await ReadAsync(start, end))
                return queries > window.MaxQueries
                    ? Blocked("incomplete", "исчерпан бюджет запросов", reduceSpan: true)
                    : Blocked("incomplete", "достигнут предел записей с одной временной меткой");
            budget.Token.ThrowIfCancellationRequested();
        }
        catch (OperationCanceledException error) when (!ct.IsCancellationRequested &&
            (budget.IsCancellationRequested || error.InnerException is TimeoutException))
        {
            return Blocked("incomplete", "исчерпан лимит времени чтения", reduceSpan: true);
        }
        catch (LokiIncompleteResponseException) when (!ct.IsCancellationRequested)
        {
            return Blocked("incomplete", "Loki не подтвердил полный ответ");
        }
        catch (Exception) when (!ct.IsCancellationRequested) { return Blocked("unavailable", "чтение не удалось"); }

        var events = new List<NormalizedAuditRecord>();
        var firedRules = new HashSet<string>(StringComparer.Ordinal);
        var latestFiredNs = long.MinValue;
        var previousRejected = rejected;
        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            var item = PostgresLogParser.Parse(entry, out var rejectedAudit);
            if (rejectedAudit is not null && (rejectedAudit.Database is null || rejectedAudit.Database == database))
                rejected = Math.Max(rejected ?? long.MinValue, entry.TimestampNs);
            if (item is null || item.Database != database) continue;
            var id = PostgresLogParser.Hash(scope + ":" + item.Database + ":" + item.Identity);

            SqlClassification? classification = null;
            SqlMaskResult? mask = null;
            if (item.Kind == AuditEventKind.Statement && item.Sql is { Length: > 0 })
            {
                classification = SqlClassifier.Classify(item.Sql);
                // The raw statement lives only in this loop; SQLite receives the masked form alone.
                mask = SqlMasker.Mask(item.Sql);
            }
            var actions = classification?.Actions ?? new HashSet<SqlAction>();
            bool? hasWhere = actions.Contains(SqlAction.WideUpdate) && !actions.Contains(SqlAction.FilteredUpdate) ? false
                : actions.Contains(SqlAction.FilteredUpdate) && !actions.Contains(SqlAction.WideUpdate) ? true
                : actions.Contains(SqlAction.WideDelete) && !actions.Contains(SqlAction.FilteredDelete) ? false
                : actions.Contains(SqlAction.FilteredDelete) && !actions.Contains(SqlAction.WideDelete) ? true
                : null;
            var sensitive = item.ObjectName is { } name && sensitiveObjects.Contains(name);
            var context = new RuleEventContext(item.Kind, item.Role, item.Database, item.ApplicationName, item.Client,
                item.Command, item.PgAuditClass, item.ObjectName, hasWhere,
                mask is { Status: "masked" } ? mask.MaskedSql : null, item.AffectedRows, sensitive, actions);
            var warnings = new List<RuleWarning>();
            foreach (var rule in rules)
                if (RuleEngine.Evaluate(rule, context))
                {
                    warnings.Add(new(rule.Id, $"сработало правило {rule.Name}") { Version = rule.Version, Name = rule.Name, Severity = rule.Severity });
                    firedRules.Add(rule.Id);
                    latestFiredNs = Math.Max(latestFiredNs, item.TimestampNs);
                }
            var auditEvent = new AuditEvent(id, item.TimestampNs, item.Kind, item.Role, item.Database, item.Client, item.SessionId,
                item.Command, item.ObjectName, classification is null ? null : classification.HasUnclassified ? "unclassified" : "classified")
            {
                ApplicationName = item.ApplicationName,
                PgAuditClass = item.PgAuditClass,
                SessionKey = item.VerifiedSessionId is { } session ? PostgresSessionId.HistoryKey(scope, session) : null,
                MaskedSql = mask is { Status: "masked" } ? mask.MaskedSql : null,
                SqlMaskStatus = mask?.Status,
                SqlFingerprint = mask?.Fingerprint,
                NormalizationVersion = mask is { Status: "masked" } ? SqlMasker.NormalizationVersion : null,
                HasWhere = hasWhere,
                AffectedRows = item.AffectedRows,
                ClassificationActions = actions.Count == 0 ? null : string.Join(",", actions.Select(a => a.ToString())),
                SensitiveObject = item.ObjectName is null ? null : sensitive
            };
            events.Add(new(auditEvent, warnings));
        }
        try
        {
            await store.SaveBatchAsync(scope, end, events, ct, rejected != previousRejected ? rejected : null);
            if (firedRules.Count > 0) await store.TouchRuleFiredAsync(firedRules, latestFiredNs, ct);
        }
        catch (Exception) when (!ct.IsCancellationRequested) { return StorageError(); }
        var catchingUp = end < through;
        if (!catchingUp) spanNs = window.MaxSpanNs;
        var detail = catchingUp ? WithCoverage("дочитываются более ранние данные Loki") : CoverageDetail();
        return new(rejected is null ? "available" : "incomplete", detail, catchingUp, ReadSucceeded: true);
    }

    private static HistoryReadResult StorageError() => new("incomplete", "не удалось обратиться к локальной базе, история не подтверждена");
}
