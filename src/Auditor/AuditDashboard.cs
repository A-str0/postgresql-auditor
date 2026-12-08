namespace Auditor;

public sealed record AuditDashboardWindow
{
    public const int BucketCount = 12;

    public AuditDashboardWindow(DateTimeOffset end, TimeSpan duration)
    {
        if (duration.Ticks <= 0 || duration.Ticks % BucketCount != 0)
            throw new ArgumentOutOfRangeException(nameof(duration));
        End = end.ToUniversalTime();
        Start = End - duration;
        BucketWidth = duration / BucketCount;
    }

    public DateTimeOffset Start { get; }
    public DateTimeOffset End { get; }
    public TimeSpan BucketWidth { get; }
    public DateTimeOffset BucketStart(int index) => Start + BucketWidth * index;
    internal static long Nanoseconds(DateTimeOffset time) => checked((time.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100);
}

public readonly record struct AuditBucket(int Connections, int Disconnections, int LoginFailures, int Statements, int SuspiciousSqlEvents, int Warnings);

public sealed record AuditRoleActivity(string Role, int DdlRecords, int WriteRecords)
{
    public int Total => DdlRecords + WriteRecords;
}

public sealed record AuditDashboard(IReadOnlyList<AuditBucket> Buckets, DateTimeOffset? CollectedThrough, IReadOnlyList<AuditWarning> RecentWarnings, IReadOnlyList<AuditRoleActivity> TopRoles);

public sealed record AuditDdlFilter(string Role, string Category, long StartNs, long EndNs)
{
    public const string Combined = "ddl-dml";
    public string Label => Category == Combined ? "DDL и WRITE" : Category;
    public DateTimeOffset Start => DateTimeOffset.UnixEpoch.AddTicks(StartNs / 100);
    public DateTimeOffset End => DateTimeOffset.UnixEpoch.AddTicks(EndNs / 100);
}
