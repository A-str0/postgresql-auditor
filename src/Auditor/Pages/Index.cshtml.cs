namespace Auditor.Pages;

public sealed class IndexModel(ProfileState state, AuditorOptions options, AuditStore store) : AuditPeriodPage(state, options, store)
{
    public int SessionCount => View.Snapshot?.Sessions.Count ?? 0;
    public int SuperuserCount => View.Snapshot?.Privileges?.Roles.Count(role => role.Superuser) ?? 0;
    public int SensitiveTableCount => Options.SensitiveTables.Count(table => table.Database == View.Lease?.Profile.Database);
    public int TotalConnections => Dashboard?.Buckets.Sum(bucket => bucket.Connections) ?? 0;
    public int TotalDisconnections => Dashboard?.Buckets.Sum(bucket => bucket.Disconnections) ?? 0;
    public int TotalLoginFailures => Dashboard?.Buckets.Sum(bucket => bucket.LoginFailures) ?? 0;
    public int TotalStatements => Dashboard?.Buckets.Sum(bucket => bucket.Statements) ?? 0;
    public int TotalSuspiciousSqlEvents => Dashboard?.Buckets.Sum(bucket => bucket.SuspiciousSqlEvents) ?? 0;

    public static bool IsStale(SourceStatus source, DateTimeOffset now) =>
        source.LastSuccess is { } last && now - last > TimeSpan.FromSeconds(30);

    public static string Status(string status) => status switch
    {
        "available" => "доступен",
        "unavailable" => "недоступен",
        "incomplete" => "чтение неполное",
        "notChecked" => "ожидание проверки",
        "notMatched" => "не связан с целью",
        _ => "не настроен"
    };

    public static string RuleLabel(string code) => CatalogLabel(code) ?? code;

    internal static string? CatalogLabel(string code) => AuditRules.Catalog.FirstOrDefault(rule => rule.Code == code)?.Label;

    public Dictionary<string, string> DdlRoutes(string role, string category) => HistoryScope is null
        ? []
        : new DdlHistoryFilter(new(role, category,
            AuditDashboardWindow.Nanoseconds(Window.Start), AuditDashboardWindow.Nanoseconds(Window.End)), HistoryScope).Routes();
}
