using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class SessionsModel(ProfileState state, AuditorOptions options, AuditStore store) : PageModel
{
    public ProfileView View { get; private set; } = null!;
    public IReadOnlyDictionary<int, string> HistoryLinks { get; private set; } = new Dictionary<int, string>();

    public async Task OnGetAsync(CancellationToken ct)
    {
        View = state.Current;
        if (View.Lease is not { } lease || View.Snapshot is not { } snapshot ||
            options.Loki is not { } loki || !loki.Matches(lease.Profile)) return;
        var database = lease.Profile.Database;
        var scope = loki.HistoryKey(lease.Profile);
        var candidates = snapshot.Sessions.Where(row => row.Database == database)
            .Select(row => (row.Pid, Key: row.HistoryKey(scope))).Where(row => row.Key is not null).ToArray();
        try
        {
            var matches = await store.FindSessionsAsync(scope, database, candidates.Select(row => row.Key!).ToArray(), ct);
            if (lease == state.Current.Lease)
                HistoryLinks = candidates.Where(row => matches.Contains(row.Key!)).ToDictionary(row => row.Pid, row => row.Key!);
            else View = state.Current;
        }
        catch (Exception) when (!ct.IsCancellationRequested) { /* A history failure must not hide the snapshot. */ }
    }
}
