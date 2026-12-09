using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class WarningQuery
{
    public int? P { get; set; }
    public string? Q { get; set; }
    public string? Rule { get; set; }
    public string? Period { get; set; }
    public string? Until { get; set; }
}

public sealed record WarningSearch(string? Query = null, string? Rule = null, string? Period = null,
    DateTimeOffset? Until = null, int PageNumber = 1)
{
    public const int QueryLimit = 160;

    public static bool IsRule(string? rule) =>
        rule is { Length: > 0 and <= 64 } && !rule.Any(char.IsWhiteSpace) && !rule.Any(char.IsControl);

    public static WarningSearch Read(WarningQuery query, out string? error)
    {
        error = null;
        var text = query.Q?.Trim();
        var rule = IsRule(query.Rule) ? query.Rule : null;
        var hours = PeriodHours(query.Period);
        DateTimeOffset? until = null;
        if (text?.Length > QueryLimit) error = $"введите не больше {QueryLimit} символов";
        else if (query.Rule is not null && rule is null) error = "выберите известное правило";
        else if (hours > 0)
        {
            var end = DateTimeOffset.UtcNow;
            if ((query.Until is not null && !DateTimeOffset.TryParseExact(query.Until, "O", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out end)) || end < DateTimeOffset.UnixEpoch.AddHours(hours) ||
                end.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks > long.MaxValue / 100)
                error = "укажите корректный период";
            else until = end.ToUniversalTime();
        }
        else if (query.Period is not (null or "all")) error = "укажите корректный период";
        return new(text is { Length: > 0 and <= QueryLimit } ? text : null, rule,
            until is null ? null : query.Period, until, Math.Max(1, query.P ?? 1));
    }

    public AuditWarningFilter Filter => new(Rule, SinceNs: Until is { } end
        ? AuditDashboardWindow.Nanoseconds(end.AddHours(-PeriodHours(Period))) : null,
        UntilNs: Until is { } until ? AuditDashboardWindow.Nanoseconds(until) : null, Query: Query);

    public Dictionary<string, string?> Routes(int page, AuditWarning? warning = null)
    {
        var prefix = warning is null ? "" : "warnings.";
        var routes = new Dictionary<string, string?>
        {
            [prefix + "p"] = page > 1 ? page.ToString(CultureInfo.InvariantCulture) : null,
            [prefix + "q"] = Query,
            [prefix + "rule"] = Rule,
            [prefix + "period"] = Period,
            [prefix + "until"] = Until?.ToString("O", CultureInfo.InvariantCulture)
        };
        if (warning is not null)
        {
            routes["id"] = warning.Event.Id;
            routes["warning"] = warning.Rule;
        }
        return routes;
    }

    private static int PeriodHours(string? period) => period switch { "1h" => 1, "24h" => 24, "7d" => 168, _ => 0 };
}

[RequestSizeLimit(8192)]
public sealed class WarningsModel(ProfileState state, AuditorOptions options, AuditStore store) : PageModel
{
    public IReadOnlyList<AuditWarning> Warnings { get; private set; } = [];
    public SourceStatus? Source { get; private set; }
    public string? Database { get; private set; }
    public string? Error { get; private set; }
    public WarningSearch Search { get; private set; } = new();
    public bool HasNext { get; private set; }
    public IReadOnlyList<RuleDefinition> Rules { get; private set; } = [];

    public async Task OnGetAsync(WarningQuery filters, CancellationToken ct)
    {
        var view = state.Current;
        Source = view.Loki;
        Rules = await SafeRulesAsync(ct);
        if (view.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        Database = lease.Profile.Database;
        Search = WarningSearch.Read(filters, out var error);
        Error = error;
        if (Error is not null) return;
        try
        {
            var result = await store.ReadWarningsAsync(loki.HistoryKey(lease.Profile), Database, ct, Search.PageNumber, Search.Filter);
            var current = state.Current;
            Source = current.Loki;
            if (lease == current.Lease) (Warnings, HasNext) = result;
            else { Database = null; Error = "профиль изменился, обновите страницу"; }
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "локальная база недоступна"; }
    }

    public string RuleTitle(string ruleId) =>
        Rules.FirstOrDefault(rule => rule.Id == ruleId)?.Name ?? ruleId;

    private async Task<IReadOnlyList<RuleDefinition>> SafeRulesAsync(CancellationToken ct)
    {
        try { return await store.LoadRulesAsync(ct); }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "локальная база недоступна"; return []; }
    }
}
