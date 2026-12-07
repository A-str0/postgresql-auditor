using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

[RequestSizeLimit(8192)]
public sealed class SettingsModel(ProfileState state, AuditorOptions options) : PageModel
{
    [BindProperty] public string Host { get; set; } = "";
    [BindProperty] public int Port { get; set; } = 5432;
    [BindProperty] public string Database { get; set; } = "";
    [BindProperty] public string UserName { get; set; } = "";
    public string Transport => options.SslMode.ToString();
    public string? Error { get; private set; }

    public void OnGet()
    {
        if (state.Current.Lease?.Profile is not { } profile) return;
        (Host, Port, Database, UserName) = (profile.Host, profile.Port, profile.Database, profile.User);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        // Read the password directly so no model-state value can echo it in the page.
        var password = (await Request.ReadFormAsync(ct))["password"].ToString();
        if (ModelState.IsValid && await state.TryActivateAsync(new ConnectionProfile(Host, Port, Database, UserName, password), ct))
            return RedirectToPage("/Index");
        Error = "Профиль не активирован. Проверьте поля, соединение, пароль и убедитесь, что наблюдатель не является superuser. Прежний профиль не изменён.";
        return Page();
    }
}
