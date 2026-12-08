using System.Globalization;

namespace Auditor.Pages;

public sealed record DdlHistoryFilter(AuditDdlFilter Filter, string HistoryScope)
{
    public const string ScopeParameter = "historyScope";

    public Dictionary<string, string> Routes(int? page = null)
    {
        var routes = new Dictionary<string, string>
        {
            [ScopeParameter] = HistoryScope, ["role"] = Filter.Role, ["class"] = Filter.Category,
            ["startNs"] = Filter.StartNs.ToString(CultureInfo.InvariantCulture), ["endNs"] = Filter.EndNs.ToString(CultureInfo.InvariantCulture)
        };
        if (page is { } number) routes["p"] = number.ToString(CultureInfo.InvariantCulture);
        return routes;
    }
}
