using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class HistoryModel(ProfileState state, AuditorOptions options, AuditStore store) : PageModel
{
    public IReadOnlyList<AuditEvent> Events { get; private set; } = [];
    public SourceStatus? Source { get; private set; }
    public string? Database { get; private set; }
    public string? Error { get; private set; }
    public string? EventId { get; private set; }

    public async Task OnGetAsync(string? id, CancellationToken ct)
    {
        var view = state.Current;
        Source = view.Loki;
        if (view.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        Database = lease.Profile.Database;
        EventId = id;
        if (id is not null && (id.Length != 64 || !id.All(char.IsAsciiHexDigit))) return;
        try
        {
            var events = await store.ReadEventsAsync(loki.HistoryKey(lease.Profile), lease.Profile.Database, id, ct);
            if (lease == state.Current.Lease) Events = events;
            else { Database = null; Error = "Профиль изменился. Обновите страницу."; }
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "Локальное хранилище недоступно."; }
    }
}
