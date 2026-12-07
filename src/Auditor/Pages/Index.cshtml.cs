using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class IndexModel(ProfileState state) : PageModel
{
    public ProfileView View { get; private set; } = null!;
    public void OnGet() => View = state.Current;

    public static string Status(string status) => status switch
    {
        "available" => "Доступен",
        "unavailable" => "Недоступен",
        "incomplete" => "Чтение неполное",
        "notChecked" => "Ожидание проверки",
        "notMatched" => "Источник не связан с целью",
        _ => "Не настроен"
    };
}
