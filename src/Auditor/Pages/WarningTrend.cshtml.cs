namespace Auditor.Pages;

public sealed class WarningTrendModel(ProfileState state, AuditorOptions options, AuditStore store) : AuditPeriodPage(state, options, store)
{
    public IReadOnlyDictionary<string, int> RuleCounts { get; private set; } = new Dictionary<string, int>();
    public int TotalWarnings => RuleCounts.Values.Sum();

    public int RuleCount(string code) => RuleCounts.TryGetValue(code, out var count) ? count : 0;

    public override async Task OnGetAsync(string? range, CancellationToken ct)
    {
        await base.OnGetAsync(range, ct);
        if (Dashboard is null || HistoryScope is null) return;
        try { RuleCounts = await Store.ReadRuleCountsAsync(HistoryScope, View.Lease!.Profile.Database, Window, ct); }
        catch (Exception) when (!ct.IsCancellationRequested) { HistoryError = "локальная база недоступна"; }
    }
}
