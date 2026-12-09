using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

[AllowAnonymous]
public sealed class LoginModel(AuditorOptions options) : PageModel
{
    [BindProperty] public string? Login { get; set; }
    public string? Error { get; private set; }

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        // Read the password directly so no model-state value can echo it in the page.
        var password = (await Request.ReadFormAsync(ct))["password"].ToString();
        var configured = options.PanelUser;
        var expected = await options.ReadPanelPasswordAsync(ct);
        if (configured is null || expected is null ||
            !FixedEquals(Login ?? "", configured) || !FixedEquals(password, expected))
        {
            Error = "неверный логин или пароль";
            return Page();
        }
        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, configured)],
                CookieAuthenticationDefaults.AuthenticationScheme)));
        return LocalRedirect("/");
    }

    private static bool FixedEquals(string left, string right)
    {
        var a = Encoding.UTF8.GetBytes(left);
        var b = Encoding.UTF8.GetBytes(right);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }
}
