using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;

namespace Auditor.Pages;

public sealed class IndexModel(ProfileState state, AuditorOptions options) : PageModel
{
    public ProfileView View { get; private set; } = null!;
    public DateTimeOffset Now { get; private set; }
    public string? GrafanaLink { get; private set; }

    public void OnGet(string? range)
    {
        View = state.Current;
        Now = DateTimeOffset.UtcNow;
        if (options.GrafanaDashboard is { } url)
            GrafanaLink = QueryHelpers.AddQueryString(url.AbsoluteUri, new Dictionary<string, string?>
            {
                ["from"] = $"now-{AuditPeriod.ForKey(range).Key}", ["to"] = "now"
            });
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
