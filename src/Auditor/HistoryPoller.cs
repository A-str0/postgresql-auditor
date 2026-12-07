namespace Auditor;

public sealed record HistoryWindow(long MaxSpanNs, long OverlapNs, long DelayNs, long InitialLookbackNs, int Limit, int MaxQueries)
{
    private const long Second = 1_000_000_000;
    public static HistoryWindow Default { get; } = new(60 * Second, 30 * Second, 2 * Second, 300 * Second, 250, 64);
}

public sealed record HistoryReadResult(string Status, string? Detail = null, bool CatchingUp = false);

public sealed class HistoryPoller(ILogSource source, AuditStore store, string scope, string database, HistoryWindow window, Func<long> clock, AuditRules rules)
{
    public async Task<HistoryReadResult> RunOnceAsync(CancellationToken ct)
    {
        var through = clock() - window.DelayNs;
        long? cursor;
        try { cursor = await store.ReadCursorAsync(scope, ct); }
        catch (Exception) when (!ct.IsCancellationRequested) { return StorageError(); }
        var next = Math.Min(cursor ?? through - window.InitialLookbackNs, through);
        var start = cursor.HasValue ? next - window.OverlapNs : next;
        var end = Math.Min(next + window.MaxSpanNs, through);
        var entries = new List<LogEntry>();
        var queries = 0;

        async Task<bool> ReadAsync(long from, long to)
        {
            if (from >= to) return true;
            if (++queries > window.MaxQueries) return false;
            var batch = await source.QueryAsync(from, to, window.Limit, ct);
            if (batch.Count < window.Limit)
            {
                if (batch.Any(e => e.TimestampNs < from || e.TimestampNs >= to))
                    throw new InvalidDataException("Loki returned entries outside the requested window.");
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
            if (!await ReadAsync(start, end)) return new("incomplete", "Предел запросов или записей Loki в одном окне; позиция сохранена без изменений.");
        }
        catch (Exception) when (!ct.IsCancellationRequested) { return new("unavailable", "Не удалось прочитать окно Loki; позиция сохранена без изменений."); }

        var events = new List<NormalizedAuditRecord>();
        foreach (var entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            if (PostgresLogParser.Parse(entry) is not { } item || item.Database != database) continue;
            var id = PostgresLogParser.Hash(scope + ":" + item.Database + ":" + item.Identity);
            var result = rules.Evaluate(item);
            var classification = result.Classification is null ? null : result.Classification.HasUnclassified ? "unclassified" : "classified";
            var auditEvent = new AuditEvent(id, item.TimestampNs, item.Kind, item.Role, item.Database, item.Client, item.SessionId,
                item.Command, item.ObjectName, classification)
            {
                SessionKey = item.VerifiedSessionId is { } session ? PostgresSessionId.HistoryKey(scope, session) : null
            };
            events.Add(new(auditEvent, result.Warnings));
        }
        try { await store.SaveBatchAsync(scope, end, events, ct); }
        catch (Exception) when (!ct.IsCancellationRequested) { return StorageError(); }
        return end < through ? new("available", "Обрабатываются более ранние окна Loki.", true) : new("available");
    }

    private static HistoryReadResult StorageError() => new("incomplete", "Не удалось прочитать или записать SQLite; история не подтверждена.");
}
