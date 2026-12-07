using System.Net;

namespace Auditor;

public sealed record RuleWarning(string Rule, string Reason);
public sealed record AuditRuleResult(SqlClassification? Classification, IReadOnlyList<RuleWarning> Warnings);
public sealed record NormalizedAuditRecord(AuditEvent Event, IReadOnlyList<RuleWarning> Warnings);
public sealed record AuditWarning(AuditEvent Event, string Rule, string Reason);

public sealed class AuditRules(string? trustedAddresses)
{
    public const string UnknownAddress = "unknown-address";
    public const string DropOrTruncate = "drop-or-truncate";
    public const string RoleOrPrivilegeChange = "role-or-privilege-change";
    public const string WideUpdate = "wide-update";
    public const string WideDelete = "wide-delete";

    public static IReadOnlyList<(string Code, string Label)> Catalog { get; } =
    [
        (UnknownAddress, "Нет в списке доверенных IP"),
        (DropOrTruncate, "DROP / TRUNCATE"),
        (RoleOrPrivilegeChange, "Изменение ролей и прав"),
        (WideUpdate, "UPDATE без WHERE"),
        (WideDelete, "DELETE без WHERE"),
    ];

    private readonly HashSet<IPAddress>? trusted = ParseAddresses(trustedAddresses);
    public bool AddressCheckEnabled => trusted is { Count: > 0 };
    public bool AddressConfigurationInvalid => !string.IsNullOrWhiteSpace(trustedAddresses) && !AddressCheckEnabled;

    public AuditRuleResult Evaluate(AuditEventContext context)
    {
        var warnings = new List<RuleWarning>();
        if ((context.Kind is AuditEventKind.Connection or AuditEventKind.LoginFailure) &&
            context.Client is { } client && trusted is { Count: > 0 } && !trusted.Contains(Normalize(client)))
            warnings.Add(new(UnknownAddress, "IP-адрес источника подключения отсутствует в настроенном списке доверенных адресов."));
        if (context.Kind != AuditEventKind.Statement) return new(null, warnings);

        var classification = context.Sql is { } sql ? SqlClassifier.Classify(sql) : new SqlClassification(new HashSet<SqlAction>(), true);
        var actions = classification.Actions;
        var command = context.Command ?? "";
        // PostgreSQL's command tag is independent of the SQL text; it can still confirm these categories when SQL is omitted.
        if (actions.Contains(SqlAction.Drop) || actions.Contains(SqlAction.Truncate) || command == "TRUNCATE TABLE" || command.StartsWith("DROP ", StringComparison.Ordinal))
            warnings.Add(new(DropOrTruncate, "Зарегистрировано действие DROP или TRUNCATE; результат и коммит не подтверждены."));
        if (actions.Contains(SqlAction.RoleChange) || actions.Contains(SqlAction.PrivilegeChange) || command is
            "CREATE ROLE" or "ALTER ROLE" or "DROP ROLE" or "ALTER ROLE SET" or "GRANT" or "REVOKE" or "ALTER DEFAULT PRIVILEGES" or "REASSIGN OWNED")
            warnings.Add(new(RoleOrPrivilegeChange, "Зарегистрирована операция изменения роли, владельца или выдачи/отзыва прав."));
        if (actions.Contains(SqlAction.WideUpdate))
            warnings.Add(new(WideUpdate, "Разбор поддерживаемой формы UPDATE не нашёл WHERE у самой операции."));
        if (actions.Contains(SqlAction.WideDelete))
            warnings.Add(new(WideDelete, "Разбор поддерживаемой формы DELETE не нашёл WHERE у самой операции."));
        return new(classification, warnings);
    }

    private static HashSet<IPAddress>? ParseAddresses(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var addresses = new HashSet<IPAddress>();
        foreach (var item in text.Split(',', StringSplitOptions.TrimEntries))
        {
            if (!IPAddress.TryParse(item, out var address) || item.Contains('%')) return null;
            addresses.Add(Normalize(address));
        }
        return addresses;
    }

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}
