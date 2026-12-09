using System.Globalization;

namespace Auditor.Pages;

public sealed class IndexModel(ProfileState state, AuditorOptions options, AuditStore store) : AuditPeriodPage(state, options, store)
{
    public int SessionCount => View.Snapshot?.Sessions.Count ?? 0;
    private const string DateTimeFormat = "yyyy-MM-dd'T'HH:mm";
    public bool HasCustomRange { get; private set; }
    public string FromInput { get; private set; } = "";
    public string ToInput { get; private set; } = "";
    public string? RangeError { get; private set; }
    public int TotalConnections => Dashboard?.Buckets.Sum(bucket => bucket.Connections) ?? 0;
    public int TotalDisconnections => Dashboard?.Buckets.Sum(bucket => bucket.Disconnections) ?? 0;
    public int TotalLoginFailures => Dashboard?.Buckets.Sum(bucket => bucket.LoginFailures) ?? 0;
    public int TotalStatements => Dashboard?.Buckets.Sum(bucket => bucket.Statements) ?? 0;
    public int TotalSuspiciousSqlEvents => Dashboard?.Buckets.Sum(bucket => bucket.SuspiciousSqlEvents) ?? 0;

    protected override bool TryConfigureWindow()
    {
        var query = Request.Query;
        HasCustomRange = query.ContainsKey("from") || query.ContainsKey("to");
        if (!HasCustomRange)
        {
            FromInput = Window.Start.ToString(DateTimeFormat, CultureInfo.InvariantCulture);
            ToInput = Window.End.ToString(DateTimeFormat, CultureInfo.InvariantCulture);
            return true;
        }

        FromInput = query["from"].ToString();
        ToInput = query["to"].ToString();
        if (query["from"].Count != 1 || query["to"].Count != 1 ||
            !TryParseTime(FromInput, out var from) || !TryParseTime(ToInput, out var to))
            RangeError = "Укажите дату и время начала и конца периода в UTC.";
        else if (from < DateTimeOffset.UnixEpoch || to > Now || from >= to)
            RangeError = "Начало должно быть раньше конца. Выберите период между 1 января 1970 года и текущим временем.";
        else
        {
            SetWindow(from, to);
            return true;
        }
        return false;
    }

    private static bool TryParseTime(string value, out DateTimeOffset time) => DateTimeOffset.TryParseExact(
        value, DateTimeFormat, CultureInfo.InvariantCulture,
        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out time);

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
