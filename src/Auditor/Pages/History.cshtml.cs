using Microsoft.AspNetCore.Mvc;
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
    public DdlHistoryFilter? DdlFilter { get; private set; }
    public bool IncludeRoutine { get; private set; }
    public WarningSearch? WarningReturn { get; private set; }
    public AuditWarning? SelectedWarning { get; private set; }
    public string? RawLogExploreLink { get; private set; }

    public async Task OnGetAsync(string? id, string? session, int? kind, int? p, bool routine, string? warning,
        [Bind(Prefix = "warnings")] WarningQuery warnings, CancellationToken ct,
        [FromQuery(Name = "class")] string? auditClass, long? startNs, long? endNs)
    {
        if (Request.Query.ContainsKey("warning")) WarningReturn = WarningSearch.Read(warnings, out _);
        EventId = id;
        var view = state.Current;
        Source = view.Loki;
        if (view.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        Database = lease.Profile.Database;
        SessionKey = session;
        IncludeRoutine = routine;
        Kind = id is null && kind is { } value && Enum.IsDefined((AuditEventKind)value) ? (AuditEventKind)value : null;
        PageNumber = id is not null ? 1 : Math.Max(1, p ?? 1);
        var query = Request.Query;
        var scope = loki.HistoryKey(lease.Profile);
        var scopes = query[DdlHistoryFilter.ScopeParameter];
        if (scopes.Count > 0 || query.ContainsKey("role") || query.ContainsKey("class") ||
            query.ContainsKey("startNs") || query.ContainsKey("endNs"))
        {
            if (scopes.Count != 1 || !string.Equals(scopes[0], scope, StringComparison.Ordinal))
            {
                Error = "Ссылка из рейтинга не соответствует активной истории Loki. Откройте ссылку из текущего рейтинга DDL/DML.";
                return;
            }
            var roleNames = query["role"];
            if (query.ContainsKey("id") || query.ContainsKey("session") || query.ContainsKey("warning") ||
                roleNames.Count != 1 || roleNames[0] is not { Length: > 0 } roleName ||
                query["class"].Count != 1 || auditClass is not (AuditDdlFilter.Combined or "DDL" or "WRITE") ||
                query["startNs"].Count != 1 || query["endNs"].Count != 1 ||
                startNs is not { } start || endNs is not { } end || start >= end)
            {
                Error = "Некорректный фильтр DDL/DML.";
                return;
            }
            DdlFilter = new(new(roleName, auditClass, start, end), scope);
            Kind = null;
        }
        if ((id is not null && !IsKey(id)) || (session is not null && !IsKey(session))) return;
        try
        {
            AuditWarning? selected = null;
            AuditPage<AuditEvent> result;
            if (WarningReturn is not null)
            {
                if (id is null || session is not null || !WarningSearch.IsRule(warning)) return;
                selected = await store.ReadWarningAsync(scope, Database, id, warning!, ct);
                result = new(selected is null ? [] : [selected.Event], false);
            }
            else result = await store.ReadEventsAsync(scope, Database, id, ct, PageNumber, session, Kind, hideRoutine: !IncludeRoutine, ddl: DdlFilter?.Filter);
            var current = state.Current;
            Source = current.Loki;
            if (lease == current.Lease)
            {
                SelectedWarning = selected;
                (Events, HasNext) = result;
                if (id is not null && Events.SingleOrDefault() is { } detail)
                {
                    RawLogExploreLink = options.RawLogExploreLink(loki, detail);
                    if (detail.Role is { } role && current.Snapshot is { Privileges: { } privileges } snapshot)
                    {
                        CurrentRole = privileges.Roles.FirstOrDefault(candidate => candidate.Name == role);
                        PrivilegesReadAt = snapshot.ReadAt;
                        PrivilegesStale = current.Postgres.Status != "available" || IndexModel.IsStale(current.Postgres, DateTimeOffset.UtcNow);
                    }
                }
            }
            else { Database = null; Error = "Профиль изменился. Обновите страницу."; }
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "Локальное хранилище недоступно."; }
    }

    private static bool IsKey(string key) => key.Length == 64 && key.All(char.IsAsciiHexDigit);
}
