using System.Net;

namespace Auditor;

public sealed record RuleWarning(string Rule, string Reason)
{
    public int? Version { get; init; }
    public string? Name { get; init; }
    public string? Severity { get; init; }
}
public sealed record AuditRuleResult(SqlClassification? Classification, IReadOnlyList<RuleWarning> Warnings);
public sealed record NormalizedAuditRecord(AuditEvent Event, IReadOnlyList<RuleWarning> Warnings);
public sealed record AuditWarning(AuditEvent Event, string Rule, string Reason)
{
    public int? RuleVersion { get; init; }
    public string? RuleName { get; init; }
    public string? Severity { get; init; }
}

/// <summary>Rule overrides persisted in SQLite: disabled rule codes and an explicit trusted-address override.</summary>
public sealed record RuleSettings(IReadOnlySet<string> DisabledRules, string? TrustedAddressesOverride)
{
    public static RuleSettings None { get; } = new(new HashSet<string>(), null);
}

/// <summary>
/// Effective rule configuration: every rule is enabled unless it is listed as disabled, and the trusted
/// address list comes from the saved override when present, otherwise from application configuration.
/// An absent or empty address list means the unknown-address check is not performed.
/// </summary>
public sealed record RuleConfiguration
{
    public static RuleConfiguration Default { get; } = new();

    public IReadOnlySet<string> DisabledRules { get; init; } = new HashSet<string>();
    public IReadOnlyList<IPAddress> TrustedAddresses { get; init; } = [];
    public bool AddressCheckEnabled => TrustedAddresses.Count > 0;
    public bool AddressConfigurationInvalid { get; init; }

    public bool IsEnabled(string rule) => !DisabledRules.Contains(rule);

    public static RuleConfiguration Resolve(string? configuredAddresses, RuleSettings settings)
    {
        var disabled = new HashSet<string>(settings.DisabledRules.Where(IsCatalogRule), StringComparer.Ordinal);
        // A saved override (possibly an empty string, which disables the address check) replaces the configured value.
        var text = settings.TrustedAddressesOverride ?? configuredAddresses;
        var valid = TryParseAddresses(text, out var addresses, out _);
        return new() { DisabledRules = disabled, TrustedAddresses = addresses, AddressConfigurationInvalid = !valid };
    }

    public static RuleConfiguration FromConfigured(string? configuredAddresses) => Resolve(configuredAddresses, RuleSettings.None);

    /// <summary>Parses a comma-separated address list. Empty input is valid and disables the address check.</summary>
    public static bool TryParseAddresses(string? text, out IReadOnlyList<IPAddress> addresses, out string? error)
    {
        addresses = [];
        error = null;
        if (string.IsNullOrWhiteSpace(text)) return true;
        var parsed = new List<IPAddress>();
        foreach (var item in text.Split(',', StringSplitOptions.TrimEntries))
        {
            if (!IPAddress.TryParse(item, out var address) || item.Contains('%'))
            {
                error = $"Некорректный IP-адрес «{item}»: укажите точные IPv4/IPv6 через запятую, без зон % и подсетей";
                return false;
            }
            parsed.Add(Normalize(address));
        }
        addresses = parsed.Distinct().ToArray();
        return true;
    }

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static bool IsCatalogRule(string code) => AuditRules.Catalog.Any(rule => rule.Code == code);
}

public sealed record AuditRuleInfo(string Code, string Label, string Description, string DisabledEffect);

public sealed class AuditRules(RuleConfiguration configuration)
{
    public const string UnknownAddress = "unknown-address";
    public const string DropOrTruncate = "drop-or-truncate";
    public const string RoleOrPrivilegeChange = "role-or-privilege-change";
    public const string WideUpdate = "wide-update";
    public const string WideDelete = "wide-delete";

    public static IReadOnlyList<AuditRuleInfo> Catalog { get; } =
    [
        new(UnknownAddress, "Нет в списке доверенных IP",
            "Помечает подключения и ошибки входа, IP-адрес которых отсутствует в списке доверенных адресов.",
            "Подключения и ошибки входа из любых адресов перестанут помечаться этим правилом."),
        new(DropOrTruncate, "DROP / TRUNCATE",
            "Помечает записи pgAudit с действием DROP или TRUNCATE по разбору SQL или метке команды. Результат и коммит не подтверждаются.",
            "Удаление объектов и очистка таблиц перестанут порождать предупреждения."),
        new(RoleOrPrivilegeChange, "Изменение ролей и прав",
            "Помечает создание, изменение и удаление ролей, выдачу и отзыв прав, изменение прав по умолчанию.",
            "Изменения ролей и прав перестанут порождать предупреждения."),
        new(WideUpdate, "UPDATE без WHERE",
            "Помечает разобранную поддерживаемую форму UPDATE без WHERE у самой операции. Отсутствие WHERE не определяет число затронутых строк.",
            "UPDATE без WHERE перестанет порождать предупреждения; сохранённые ранее предупреждения не пересчитываются."),
        new(WideDelete, "DELETE без WHERE",
            "Помечает разобранную поддерживаемую форму DELETE без WHERE у самой операции. Отсутствие WHERE не определяет число затронутых строк.",
            "DELETE без WHERE перестанет порождать предупреждения; сохранённые ранее предупреждения не пересчитываются."),
    ];

    public RuleConfiguration Configuration => configuration;
    private readonly HashSet<IPAddress>? trusted = configuration.AddressCheckEnabled ? [.. configuration.TrustedAddresses] : null;
    public bool AddressCheckEnabled => configuration.AddressCheckEnabled;
    public bool AddressConfigurationInvalid => configuration.AddressConfigurationInvalid;

    public AuditRuleResult Evaluate(AuditEventContext context)
    {
        var warnings = new List<RuleWarning>();
        if (configuration.IsEnabled(UnknownAddress) &&
            (context.Kind is AuditEventKind.Connection or AuditEventKind.LoginFailure) &&
            context.Client is { } client && trusted is { Count: > 0 } && !trusted.Contains(Normalize(client)))
            warnings.Add(new(UnknownAddress, "IP-адрес источника подключения отсутствует в настроенном списке доверенных адресов"));
        if (context.Kind != AuditEventKind.Statement) return new(null, warnings);

        var classification = context.Sql is { } sql ? SqlClassifier.Classify(sql) : new SqlClassification(new HashSet<SqlAction>(), true);
        var actions = classification.Actions;
        var command = context.Command ?? "";
        // PostgreSQL's command tag is independent of the SQL text; it can still confirm these categories when SQL is omitted.
        if (configuration.IsEnabled(DropOrTruncate) &&
            (actions.Contains(SqlAction.Drop) || actions.Contains(SqlAction.Truncate) || command == "TRUNCATE TABLE" || command.StartsWith("DROP ", StringComparison.Ordinal)))
            warnings.Add(new(DropOrTruncate, "Зарегистрировано действие DROP или TRUNCATE, результат и коммит не подтверждены"));
        if (configuration.IsEnabled(RoleOrPrivilegeChange) &&
            (actions.Contains(SqlAction.RoleChange) || actions.Contains(SqlAction.PrivilegeChange) || command is
            "CREATE ROLE" or "ALTER ROLE" or "DROP ROLE" or "ALTER ROLE SET" or "GRANT" or "REVOKE" or "ALTER DEFAULT PRIVILEGES" or "REASSIGN OWNED"))
            warnings.Add(new(RoleOrPrivilegeChange, "Изменение роли, владельца или выдача/отзыв прав"));
        if (configuration.IsEnabled(WideUpdate) && actions.Contains(SqlAction.WideUpdate))
            warnings.Add(new(WideUpdate, "Разбор UPDATE не нашёл WHERE у самой операции"));
        if (configuration.IsEnabled(WideDelete) && actions.Contains(SqlAction.WideDelete))
            warnings.Add(new(WideDelete, "Разбор DELETE не нашёл WHERE у самой операции"));
        return new(classification, warnings);
    }

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}
