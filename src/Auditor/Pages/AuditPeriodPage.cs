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

/// <summary>View model for the shared per-interval bar chart. Bucket labels are optional per-interval start times.</summary>
public sealed record TrendChartModel(IReadOnlyList<int> Values, IReadOnlyList<string?> BucketLabels, string EndLabel, string Label)
{
    public static TrendChartModel Create(IReadOnlyList<int> values, AuditDashboardWindow window, string label)
    {
        var format = TimeLabelFormat(window);
        return new(values, Enumerable.Range(0, values.Count)
            .Select(index => index % 3 == 0 ? window.BucketStart(index).ToString(format) : null).ToArray(),
            window.End.ToString(format), label);
    }

    public static string TimeLabelFormat(AuditDashboardWindow window) =>
        window.BucketWidth.Ticks % TimeSpan.TicksPerMinute == 0 ? "dd.MM HH:mm" : "dd.MM HH:mm:ss";
}

public abstract class AuditPeriodPage(ProfileState state, AuditorOptions options, AuditStore store) : PageModel
{
    protected AuditorOptions Options { get; } = options;
    protected AuditStore Store => store;
    public ProfileView View { get; private set; } = null!;
    public AuditPeriod Period { get; private set; } = null!;
    public AuditDashboardWindow Window { get; private set; } = null!;
    public AuditDashboard? Dashboard { get; private set; }
    public DateTimeOffset Now { get; private set; } = DateTimeOffset.UtcNow;
    protected string HistoryScope { get; private set; } = null!;
    public string? HistoryError { get; protected set; }
    public bool HistoryDelayed => View.Loki.Status != "available" || IndexModel.IsStale(View.Loki, Now) || View.Loki.Detail is not null;
    // Saved-data presence only: a stored cursor or retained events. It is not proof that the whole period is complete.
    public bool HasSavedHistory => Dashboard is { } result &&
        (result.CollectedThrough is not null || result.Buckets.Any(bucket => bucket.Connections > 0 ||
            bucket.Disconnections > 0 || bucket.LoginFailures > 0 || bucket.Statements > 0));

    public virtual async Task OnGetAsync(string? range, CancellationToken ct)
    {
        View = state.Current;
        Period = AuditPeriod.ForKey(range);
        Now = DateTimeOffset.UtcNow;
        Window = new(Now, Period.Duration);
        if (!TryConfigureWindow()) return;
        if (View.Lease is not { } lease || Options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        try
        {
            HistoryScope = loki.HistoryKey(lease.Profile);
            var result = await store.ReadDashboardAsync(HistoryScope, lease.Profile.Database, Window, ct);
            View = state.Current;
            if (lease == View.Lease) Dashboard = result;
            else HistoryError = "профиль изменился, обновите страницу";
        }
        catch (Exception) when (!ct.IsCancellationRequested) { HistoryError = "локальная база недоступна"; }
    }

    protected virtual bool TryConfigureWindow() => true;

    protected void SetWindow(DateTimeOffset start, DateTimeOffset end) => Window = new(end, end - start);
}
