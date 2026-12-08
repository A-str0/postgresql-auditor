using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed record AuditPeriod(string Key, string Label, TimeSpan Duration, string BucketLabel)
{
    public static IReadOnlyList<AuditPeriod> Choices { get; } =
    [
        new("1h", "1 час", TimeSpan.FromHours(1), "5 мин"),
        new("6h", "6 часов", TimeSpan.FromHours(6), "30 мин"),
        new("24h", "24 часа", TimeSpan.FromHours(24), "2 часа")
    ];

    public static AuditPeriod ForKey(string? key) => Choices.FirstOrDefault(period => period.Key == key) ?? Choices[0];
}

public abstract class AuditPeriodPage(ProfileState state, AuditorOptions options, AuditStore store) : PageModel
{
    public ProfileView View { get; private set; } = null!;
    public AuditPeriod Period { get; private set; } = null!;
    public AuditDashboardWindow Window { get; private set; } = null!;
    public AuditDashboard? Dashboard { get; private set; }
    protected string HistoryScope { get; private set; } = null!;
    public string? HistoryError { get; private set; }
    public bool HistoryDelayed => View.Loki.Status != "available" || IndexModel.IsStale(View.Loki, Window.End) || View.Loki.Detail is not null;
    public bool HistoryConfirmed => Dashboard is { } result &&
        (result.CollectedThrough is not null || result.Buckets.Any(bucket => bucket.Connections > 0 ||
            bucket.Disconnections > 0 || bucket.LoginFailures > 0 || bucket.Statements > 0));

    public async Task OnGetAsync(string? range, CancellationToken ct)
    {
        View = state.Current;
        Period = AuditPeriod.ForKey(range);
        Window = new(DateTimeOffset.UtcNow, Period.Duration);
        if (View.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        try
        {
            HistoryScope = loki.HistoryKey(lease.Profile);
            var result = await store.ReadDashboardAsync(HistoryScope, lease.Profile.Database, Window, ct);
            View = state.Current;
            if (lease == View.Lease) Dashboard = result;
            else HistoryError = "Профиль изменился. Обновите страницу.";
        }
        catch (Exception) when (!ct.IsCancellationRequested) { HistoryError = "Локальное хранилище недоступно."; }
    }
}
