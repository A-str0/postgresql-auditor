using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class SessionsModel(ProfileState state, AuditorOptions options, AuditStore store) : PageModel
{
    public ProfileView View { get; private set; } = null!;
    public IReadOnlyDictionary<int, string> HistoryLinks { get; private set; } = new Dictionary<int, string>();
    public bool DatabaseOnly { get; private set; }
    public bool ActiveOnly { get; private set; }
    public IEnumerable<SessionSnapshot> Sessions => View.Snapshot?.Sessions.Where(row =>
        (!DatabaseOnly || row.Database == View.Lease?.Profile.Database) && (!ActiveOnly || row.State == "active")) ?? [];

    public async Task OnGetAsync(string? scope, string? activity, CancellationToken ct)
    {
        View = state.Current;
        DatabaseOnly = scope == "database";
        ActiveOnly = activity == "active";
        if (View.Lease is not { } lease || View.Snapshot is null ||
            options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        var database = lease.Profile.Database;
        var historyScope = loki.HistoryKey(lease.Profile);
        var candidates = Sessions.Where(row => row.Database == database)
            .Select(row => (row.Pid, Key: row.HistoryKey(historyScope))).Where(row => row.Key is not null).ToArray();
        try
        {
            var matches = await store.FindSessionsAsync(historyScope, database, candidates.Select(row => row.Key!).ToArray(), ct);
            if (lease == state.Current.Lease)
                HistoryLinks = candidates.Where(row => matches.Contains(row.Key!)).ToDictionary(row => row.Pid, row => row.Key!);
            else View = state.Current;
        }
        catch (Exception) when (!ct.IsCancellationRequested) { /* A history failure must not hide the snapshot. */ }
    }
}
