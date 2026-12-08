namespace Auditor.Pages;

public sealed class DdlRankingModel(ProfileState state, AuditorOptions options, AuditStore store) : AuditPeriodPage(state, options, store)
{
    public Dictionary<string, string> HistoryRoutes(string role, string category) => new DdlHistoryFilter(new(role, category,
        AuditDashboardWindow.Nanoseconds(Window.Start), AuditDashboardWindow.Nanoseconds(Window.End)), HistoryScope).Routes();
}
