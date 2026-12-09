using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Npgsql;

namespace Auditor.Pages;

[RequestSizeLimit(8192)]
public sealed class SettingsModel(ProfileState state, AuditorOptions options, PostgresSource postgres) : PageModel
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
        if (!ModelState.IsValid)
        {
            Error = "заполните все поля";
            return Page();
        }
        // Read the password directly so no model-state value can echo it in the page.
        var password = (await Request.ReadFormAsync(ct))["password"].ToString();
        var candidate = new ConnectionProfile(Host ?? "", Port, Database ?? "", UserName ?? "", password);
        if (!candidate.IsValid)
        {
            Error = "заполните все поля";
            return Page();
        }
        try { await postgres.ProbeAsync(candidate, ct); }
        // Messages never include the password or the connection string.
        catch (Exception error) when (!ct.IsCancellationRequested)
        {
            Error = ClassifyFailure(error, candidate);
            return Page();
        }
        if (!await state.TryActivateAsync(candidate, ct))
        {
            Error = "профиль не активирован";
            return Page();
        }
        return RedirectToPage("/Index");
    }

    public static string ClassifyFailure(Exception error, ConnectionProfile candidate) => error switch
    {
        SuperuserObserverException => "роль не должна быть SUPERUSER",
        PostgresException { SqlState: "28P01" } => "неверная роль или пароль",
        PostgresException { SqlState: "28000" } => "роль не существует или запрещена pg_hba.conf",
        PostgresException => "сервер отклонил подключение",
        NpgsqlException or TimeoutException => "сервер недоступен",
        _ => "не удалось проверить подключение"
    };
}
