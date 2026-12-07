namespace Auditor;

public sealed record HistoryWindow(long MaxSpanNs, long OverlapNs, long DelayNs, long InitialLookbackNs, int Limit, int MaxQueries, long MinSpanNs = 1)
{
    private const long Second = 1_000_000_000;
    public static HistoryWindow Default { get; } = new(60 * Second, 30 * Second, 2 * Second, 300 * Second, 250, 64, Second);
}

public sealed record HistoryReadResult(string Status, string? Detail = null, bool CatchingUp = false, bool ReadSucceeded = false);

public sealed class HistoryPoller(ILogSource source, AuditStore store, string scope, string database, HistoryWindow window, Func<long> clock, AuditRules rules)
{
    private long spanNs = window.MaxSpanNs;
    private long? initialStart;

    public async Task<HistoryReadResult> RunOnceAsync(CancellationToken ct, TimeSpan? queryTimeout = null)
    {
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
            ? FormattableString.Invariant($"Сохранена неполная история: запись pgAudit не распознана или не содержит имени БД (последнее обнаружение: {DateTimeOffset.UnixEpoch.AddTicks(ns / 100):u}, время Loki).")
            : null;
        string WithCoverage(string detail) => CoverageDetail() is { } coverage ? $"{detail} {coverage}" : detail;

        HistoryReadResult Blocked(string status, string reason, bool reduceSpan = false)
        {
            var smaller = Math.Max(window.MinSpanNs, (end - next) / 2);
            var reduced = reduceSpan && smaller < end - next;
            if (reduced) spanNs = smaller;
            var retry = " Позиция чтения не изменена." + (reduced ? " Следующая попытка использует меньшее окно." : "");
            return new(status, WithCoverage(FormattableString.Invariant($"Заблокирован интервал Loki [{readFrom}, {readTo}) нс Unix: {reason}.{retry}")));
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
        var previousRejected = rejected;
        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            var item = PostgresLogParser.Parse(entry, out var rejectedAudit);
            if (rejectedAudit is not null && (rejectedAudit.Database is null || rejectedAudit.Database == database))
                rejected = Math.Max(rejected ?? long.MinValue, entry.TimestampNs);
            if (item is null || item.Database != database) continue;
            var id = PostgresLogParser.Hash(scope + ":" + item.Database + ":" + item.Identity);
            var result = rules.Evaluate(item);
            var classification = result.Classification is null ? null : result.Classification.HasUnclassified ? "unclassified" : "classified";
            var auditEvent = new AuditEvent(id, item.TimestampNs, item.Kind, item.Role, item.Database, item.Client, item.SessionId,
                item.Command, item.ObjectName, classification)
            {
                ApplicationName = item.ApplicationName,
                PgAuditClass = item.PgAuditClass,
                SessionKey = item.VerifiedSessionId is { } session ? PostgresSessionId.HistoryKey(scope, session) : null
            };
            events.Add(new(auditEvent, result.Warnings));
        }
        try { await store.SaveBatchAsync(scope, end, events, ct, rejected != previousRejected ? rejected : null); }
        catch (Exception) when (!ct.IsCancellationRequested) { return StorageError(); }
        var catchingUp = end < through;
        if (!catchingUp) spanNs = window.MaxSpanNs;
        var detail = catchingUp ? WithCoverage("Обрабатываются более ранние окна Loki.") : CoverageDetail();
        return new(rejected is null ? "available" : "incomplete", detail, catchingUp, ReadSucceeded: true);
    }

    private static HistoryReadResult StorageError() => new("incomplete", "Не удалось прочитать или записать SQLite; история не подтверждена.");
}
