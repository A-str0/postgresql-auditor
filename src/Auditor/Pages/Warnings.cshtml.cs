using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class WarningQuery
{
    public int? P { get; set; }
    public bool Evidence { get; set; }
    public string? Q { get; set; }
    public string? Rule { get; set; }
    public string? Role { get; set; }
    public string? Client { get; set; }
    public string? Since { get; set; }
    public string? Period { get; set; }
    public string? Until { get; set; }
    public string? View { get; set; }
    public string? GroupRule { get; set; }
    public string? GroupRole { get; set; }
    public string? GroupClient { get; set; }
    public int? ReturnPage { get; set; }
}

public sealed class WarningsModel(ProfileState state, AuditorOptions options, AuditStore store, AuditRules rules) : PageModel
{
    public const int SearchLimit = 160;
    public IReadOnlyList<AuditWarningGroup> Groups { get; private set; } = [];
    public IReadOnlyList<AuditWarning> Warnings { get; private set; } = [];
    public SourceStatus? Source { get; private set; }
    public string? Database { get; private set; }
    public string? Error { get; private set; }
    public int PageNumber { get; private set; }
    public bool HasNext { get; private set; }
    public bool Evidence { get; private set; }
    public string? Search { get; private set; }
    public string? Rule { get; private set; }
    public string? Role { get; private set; }
    public string? Since { get; private set; }
    public string? Period { get; private set; }
    public string? Until { get; private set; }
    public string? GroupRule { get; private set; }
    public string? GroupRole { get; private set; }
    public string? GroupClient { get; private set; }
    public int? ReturnPage { get; private set; }
    public bool Focus { get; private set; }
    public bool AddressCheckEnabled => rules.AddressCheckEnabled;
    public bool AddressConfigurationInvalid => rules.AddressConfigurationInvalid;

    public Dictionary<string, string?> Routes(int? page = null, AuditWarningGroup? group = null, bool back = false) => new()
    {
        ["p"] = (back ? ReturnPage : page)?.ToString(CultureInfo.InvariantCulture),
        ["q"] = Search,
        ["rule"] = Rule,
        ["role"] = Role,
        ["since"] = Since,
        ["period"] = Period,
        ["until"] = Until,
        ["view"] = Focus ? "focus" : "all",
        ["evidence"] = !back && (Evidence || group is not null) ? "true" : null,
        ["groupRule"] = back ? null : group?.Latest.Rule ?? GroupRule,
        ["groupRole"] = back ? null : group is null ? GroupRole : group.Latest.Event.Role,
        ["groupClient"] = back ? null : group is null ? GroupClient : group.Latest.Event.Client?.ToString(),
        ["returnPage"] = back ? null : (group is null ? ReturnPage : PageNumber)?.ToString(CultureInfo.InvariantCulture)
    };

    public async Task OnGetAsync(WarningQuery filters, CancellationToken ct)
    {
        var view = state.Current;
        Source = view.Loki;
        if (view.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        Database = lease.Profile.Database;
        Evidence = filters.Evidence;
        var legacyEvidence = Evidence && filters.GroupRule is null;
        Rule = legacyEvidence ? null : filters.Rule;
        Role = legacyEvidence ? null : filters.Role;
        Search = filters.Q?.Trim();
        if (Search == "") Search = null;
        PageNumber = Math.Max(1, filters.P ?? 1);
        ReturnPage = Evidence && filters.ReturnPage > 1 ? filters.ReturnPage : null;
        Focus = filters.View == "focus" || filters.View is null && !legacyEvidence && Rule != AuditRules.UnknownAddress;
        if (Search?.Length > SearchLimit)
        {
            Error = $"Введите не более {SearchLimit} символов для поиска.";
            return;
        }
        if (!TryPeriod(filters, out var sinceNs, out var untilNs))
        {
            Error = "Укажите корректный период (UTC).";
            return;
        }
        IPAddress? address = null;
        if (Evidence)
        {
            GroupRule = legacyEvidence ? filters.Rule : filters.GroupRule;
            GroupRole = legacyEvidence ? filters.Role : filters.GroupRole;
            GroupClient = legacyEvidence ? filters.Client : filters.GroupClient;
            if (GroupRule is null || (GroupClient is not null && !IPAddress.TryParse(GroupClient, out address)) ||
                (Rule is not null && Rule != GroupRule) || (Role is not null && Role != GroupRole))
            {
                Error = "Неверная ссылка на группу предупреждений.";
                return;
            }
        }
        try
        {
            var filter = new AuditWarningFilter(Evidence ? GroupRule : Rule, Evidence ? GroupRole : Role, address,
                sinceNs, Evidence, untilNs, Search, Focus);
            var scope = loki.HistoryKey(lease.Profile);
            if (Evidence) (Warnings, HasNext) = await store.ReadWarningsAsync(scope, lease.Profile.Database, ct, PageNumber, filter);
            else (Groups, HasNext) = await store.ReadWarningGroupsAsync(scope, lease.Profile.Database, filter, ct, PageNumber);
            if (lease != state.Current.Lease)
            {
                Database = null;
                Error = "Профиль изменился. Обновите страницу.";
            }
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "Локальное хранилище недоступно."; }
    }

    private bool TryPeriod(WarningQuery filters, out long? sinceNs, out long? untilNs)
    {
        sinceNs = untilNs = null;
        if (filters.Period == "all" || (filters.Period is null && filters.Since is null)) return true;
        if (filters.Period is null or "since")
        {
            Since = filters.Since;
            if (!DateTimeOffset.TryParseExact(Since, "yyyy-MM-dd'T'HH:mm", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var start) || !IsStoreTime(start)) return false;
            sinceNs = AuditDashboardWindow.Nanoseconds(start);
            return true;
        }

        var hours = filters.Period switch { "1h" => 1, "24h" => 24, "7d" => 168, _ => 0 };
        if (hours == 0) return false;
        Period = filters.Period;
        var end = DateTimeOffset.UtcNow;
        if (filters.Until is not null && (!DateTimeOffset.TryParseExact(filters.Until, "O", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out end) || !IsStoreTime(end) || end < DateTimeOffset.UnixEpoch.AddHours(hours))) return false;
        Until = end.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        sinceNs = AuditDashboardWindow.Nanoseconds(end.AddHours(-hours));
        untilNs = AuditDashboardWindow.Nanoseconds(end);
        return true;
    }

    private static bool IsStoreTime(DateTimeOffset value) => value >= DateTimeOffset.UnixEpoch &&
        value.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks <= long.MaxValue / 100;
}
