using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class PrivilegesModel(ProfileState state, AuditorOptions options) : PageModel
{
    public ProfileView View { get; private set; } = null!;
    public RoleSnapshot? Selected { get; private set; }
    public IReadOnlyList<SensitiveTable> SensitiveTables { get; private set; } = [];
    public void OnGet(long? role)
    {
        View = state.Current;
        SensitiveTables = options.SensitiveTables.Where(item => item.Database == View.Lease?.Profile.Database).ToArray();
        var roles = View.Snapshot?.Privileges?.Roles;
        Selected = roles?.FirstOrDefault(r => r.Oid == role) ?? roles?.FirstOrDefault(r => r.Name == View.Lease?.Profile.User);
    }

    public static string KindLabel(AuditedObjectKind kind) => kind switch
    {
        AuditedObjectKind.Database => "База данных", AuditedObjectKind.Schema => "Схема", _ => "Табличный объект"
    };
    public static string FutureKind(string kind) => kind switch
    {
        "r" => "Таблицы и представления", "S" => "Последовательности", "f" => "Функции и процедуры", "T" => "Типы", "n" => "Схемы", _ => kind
    };
    public static string OriginLabel(PrivilegeSnapshot snapshot, EffectiveGrant grant) => grant.Origin switch
    {
        PrivilegeOrigin.Public => "PUBLIC", PrivilegeOrigin.Direct => "напрямую",
        PrivilegeOrigin.Inherited => "наследование через " + snapshot.RoleName(grant.Via),
        PrivilegeOrigin.BuiltInRole => "встроенное право роли " + snapshot.RoleName(grant.Via),
        _ => "superuser"
    };
}
