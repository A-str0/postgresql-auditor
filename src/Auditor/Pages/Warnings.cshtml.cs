using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class WarningsModel(ProfileState state, AuditorOptions options, AuditStore store, AuditRules rules) : PageModel
{
    public IReadOnlyList<AuditWarning> Warnings { get; private set; } = [];
    public SourceStatus? Source { get; private set; }
    public string? Database { get; private set; }
    public string? Error { get; private set; }
    public int PageNumber { get; private set; }
    public bool HasNext { get; private set; }
    public bool AddressCheckEnabled => rules.AddressCheckEnabled;
    public bool AddressConfigurationInvalid => rules.AddressConfigurationInvalid;

    public async Task OnGetAsync(int? p, CancellationToken ct)
    {
        var view = state.Current;
        Source = view.Loki;
        if (view.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        Database = lease.Profile.Database;
        PageNumber = Math.Max(1, p ?? 1);
        try
        {
            var result = await store.ReadWarningsAsync(loki.HistoryKey(lease.Profile), lease.Profile.Database, ct, PageNumber);
            if (lease == state.Current.Lease) (Warnings, HasNext) = result;
            else { Database = null; Error = "Профиль изменился. Обновите страницу."; }
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "Локальное хранилище недоступно."; }
    }
}
