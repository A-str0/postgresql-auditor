using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class WarningsModel(ProfileState state, AuditorOptions options, AuditStore store, AuditRules rules) : PageModel
{
    public IReadOnlyList<AuditWarningGroup> Groups { get; private set; } = [];
    public IReadOnlyList<AuditWarning> Warnings { get; private set; } = [];
    public SourceStatus? Source { get; private set; }
    public string? Database { get; private set; }
    public string? Error { get; private set; }
    public int PageNumber { get; private set; }
    public bool HasNext { get; private set; }
    public bool Evidence { get; private set; }
    public string? Rule { get; private set; }
    public string? Role { get; private set; }
    public string? Client { get; private set; }
    public string? Since { get; private set; }
    public bool AddressCheckEnabled => rules.AddressCheckEnabled;
    public bool AddressConfigurationInvalid => rules.AddressConfigurationInvalid;

    public Dictionary<string, string?> Routes(int? page = null, AuditWarningGroup? group = null) => new()
    {
        ["p"] = page?.ToString(CultureInfo.InvariantCulture),
        ["evidence"] = Evidence || group is not null ? "true" : null,
        ["rule"] = group?.Latest.Rule ?? Rule,
        ["role"] = group is null ? Role : group.Latest.Event.Role,
        ["client"] = group is null ? Client : group.Latest.Event.Client?.ToString(),
        ["since"] = Since
    };

    public async Task OnGetAsync(int? p, bool evidence, string? rule, string? role, string? client, string? since, CancellationToken ct)
    {
        var view = state.Current;
        Source = view.Loki;
        if (view.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        Database = lease.Profile.Database;
        (Rule, Role, Client, Since, Evidence) = (rule, role, client, since, evidence);
        PageNumber = Math.Max(1, p ?? 1);
        long? sinceNs = null;
        if (since is not null)
        {
            if (!DateTimeOffset.TryParseExact(since, "yyyy-MM-dd'T'HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var start)
                || start < DateTimeOffset.UnixEpoch || start.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks > long.MaxValue / 100)
            {
                Error = "Укажите корректное время начала (UTC).";
                return;
            }
            sinceNs = AuditDashboardWindow.Nanoseconds(start);
        }
        IPAddress? address = null;
        if (evidence && (rule is null || (client is not null && !IPAddress.TryParse(client, out address))))
        {
            Error = "Неверная ссылка на группу предупреждений.";
            return;
        }
        try
        {
            var filter = new AuditWarningFilter(rule, role, address, sinceNs, evidence);
            var scope = loki.HistoryKey(lease.Profile);
            if (evidence) (Warnings, HasNext) = await store.ReadWarningsAsync(scope, lease.Profile.Database, ct, PageNumber, filter);
            else (Groups, HasNext) = await store.ReadWarningGroupsAsync(scope, lease.Profile.Database, filter, ct, PageNumber);
            if (lease != state.Current.Lease)
            {
                Database = null;
                Error = "Профиль изменился. Обновите страницу.";
            }
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "Локальное хранилище недоступно."; }
    }
}
