using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;

namespace Auditor.Pages;

public sealed record OverviewRange(string Key, string Label, TimeSpan Duration, string BucketLabel);
public sealed record OverviewSeries(string Label, string Color, IReadOnlyList<int> Values, string? Unit = null)
{
    public int Total => Values.Sum();
    public int Peak => Values.Max();
}

public sealed class IndexModel(ProfileState state, AuditorOptions options, AuditStore store) : PageModel
{
    public static IReadOnlyList<OverviewRange> Ranges { get; } =
    [
        new("1h", "1 час", TimeSpan.FromHours(1), "5 мин"),
        new("6h", "6 часов", TimeSpan.FromHours(6), "30 мин"),
        new("24h", "24 часа", TimeSpan.FromHours(24), "2 часа")
    ];

    public ProfileView View { get; private set; } = null!;
    public OverviewRange Range { get; private set; } = null!;
    public AuditDashboardWindow Window { get; private set; } = null!;
    public AuditDashboard? Dashboard { get; private set; }
    public IReadOnlyList<OverviewSeries> Series { get; private set; } = [];
    public string? HistoryError { get; private set; }
    public bool HasRecordedEvents => Series.Any(series => series.Total > 0);
    public AuditRetention Retention => options.Retention;
    public string? GrafanaLink => options.GrafanaDashboard is { } url
        ? QueryHelpers.AddQueryString(url.AbsoluteUri, new Dictionary<string, string?> { ["from"] = $"now-{Range.Key}", ["to"] = "now" })
        : null;

    public bool PostgresFresh => View.Postgres.Status == "available" && !IsStale(View.Postgres, Window.End);
    public bool HistoryDelayed => View.Loki.Status != "available" || IsStale(View.Loki, Window.End) || View.Loki.Detail is not null;

    public async Task OnGetAsync(string? range, CancellationToken ct)
    {
        View = state.Current;
        Range = Ranges.FirstOrDefault(candidate => candidate.Key == range) ?? Ranges[0];
        Window = new(DateTimeOffset.UtcNow, Range.Duration);
        if (View.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        try
        {
            var result = await store.ReadDashboardAsync(loki.HistoryKey(lease.Profile), lease.Profile.Database, Window, ct);
            if (lease != state.Current.Lease)
            {
                View = state.Current;
                HistoryError = "Профиль изменился. Обновите страницу.";
                return;
            }
            Dashboard = result;
            Series =
            [
                new("Успешные входы", "green", result.Buckets.Select(bucket => bucket.Connections).ToArray()),
                new("Завершения сеансов", "blue", result.Buckets.Select(bucket => bucket.Disconnections).ToArray()),
                new("Ошибки входа", "red", result.Buckets.Select(bucket => bucket.LoginFailures).ToArray()),
                new("Действия pgAudit", "violet", result.Buckets.Select(bucket => bucket.Statements).ToArray()),
                new("Подозрительные SQL-события", "amber", result.Buckets.Select(bucket => bucket.SuspiciousSqlEvents).ToArray(),
                    "Сохранённые SQL-события хотя бы с одним предупреждением; входы и сеансы не учитываются. Не подтверждает нарушение или результат операции."),
                new("Предупреждения", "amber", result.Buckets.Select(bucket => bucket.Warnings).ToArray(),
                    "Все сохранённые срабатывания правил, включая входы. Одно событие может дать несколько срабатываний.")
            ];
        }
        catch (Exception) when (!ct.IsCancellationRequested) { HistoryError = "Локальное хранилище недоступно."; }
    }

    public static bool IsStale(SourceStatus source, DateTimeOffset now) =>
        source.LastSuccess is { } last && now - last > TimeSpan.FromSeconds(30);

    public static string Status(string status) => status switch
    {
        "available" => "Доступен",
        "unavailable" => "Недоступен",
        "incomplete" => "Чтение неполное",
        "notChecked" => "Ожидание проверки",
        "notMatched" => "Источник не связан с целью",
        _ => "Не настроен"
    };
}
