using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class SessionsModel(ProfileState state) : PageModel
{
    public ProfileView View { get; private set; } = null!;
    public void OnGet() => View = state.Current;
}
