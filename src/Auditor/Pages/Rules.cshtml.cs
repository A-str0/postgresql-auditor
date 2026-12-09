using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class RulesModel(AuditStore store) : PageModel
{
    public IReadOnlyList<RuleDefinition> Rules { get; private set; } = [];
    public string? Error { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        try { Rules = await store.LoadRulesAsync(ct); }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "локальная база недоступна"; }
    }

    public static string SeverityLabel(string severity) => severity switch
    {
        "high" => "высокая",
        "medium" => "средняя",
        _ => "низкая"
    };
}
