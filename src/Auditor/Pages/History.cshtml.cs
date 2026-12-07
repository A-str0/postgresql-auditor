using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class HistoryModel(ProfileState state, AuditorOptions options, AuditStore store) : PageModel
{
    public IReadOnlyList<AuditEvent> Events { get; private set; } = [];
    public SourceStatus? Source { get; private set; }
    public string? Database { get; private set; }
    public string? Error { get; private set; }
    public string? EventId { get; private set; }
    public string? SessionKey { get; private set; }
    public int PageNumber { get; private set; }
    public bool HasNext { get; private set; }
    public RoleSnapshot? CurrentRole { get; private set; }
    public DateTimeOffset? PrivilegesReadAt { get; private set; }
    public bool PrivilegesStale { get; private set; }
    public AuditEventKind? Kind { get; private set; }
    public bool IncludeRoutine { get; private set; }

    public async Task OnGetAsync(string? id, string? session, int? kind, int? p, bool routine, CancellationToken ct)
    {
        var view = state.Current;
        Source = view.Loki;
        if (view.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        Database = lease.Profile.Database;
        EventId = id;
        SessionKey = session;
        IncludeRoutine = routine;
        Kind = id is null && kind is { } value && Enum.IsDefined((AuditEventKind)value) ? (AuditEventKind)value : null;
        PageNumber = id is not null ? 1 : Math.Max(1, p ?? 1);
        if ((id is not null && !IsKey(id)) || (session is not null && !IsKey(session))) return;
        try
        {
            var result = await store.ReadEventsAsync(loki.HistoryKey(lease.Profile), lease.Profile.Database, id, ct, PageNumber, session, Kind, hideRoutine: !IncludeRoutine);
            var current = state.Current;
            if (lease == current.Lease)
            {
                (Events, HasNext) = result;
                if (id is not null && Events.SingleOrDefault()?.Role is { } role &&
                    current.Snapshot is { Privileges: { } privileges } snapshot)
                {
                    CurrentRole = privileges.Roles.FirstOrDefault(candidate => candidate.Name == role);
                    PrivilegesReadAt = snapshot.ReadAt;
                    PrivilegesStale = current.Postgres.Status != "available" || IndexModel.IsStale(current.Postgres, DateTimeOffset.UtcNow);
                }
            }
            else { Database = null; Error = "Профиль изменился. Обновите страницу."; }
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "Локальное хранилище недоступно."; }
    }

    private static bool IsKey(string key) => key.Length == 64 && key.All(char.IsAsciiHexDigit);
}
