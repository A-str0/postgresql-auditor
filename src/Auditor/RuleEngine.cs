using System.Net;
using System.Text.Json;

namespace Auditor;

public enum RuleField
{
    EventKind, Role, Database, ApplicationName, ClientIp, Command, PgauditClass, ObjectName,
    HasWhere, MaskedSql, AffectedRows, SensitiveObject, ClassificationAction
}

public enum RuleOperator
{
    Equals, NotEquals, InList, Contains, InCidr, NotInCidr, Greater, GreaterOrEqual, Less, LessOrEqual, HasLabel
}

public sealed record RuleCondition(RuleField Field, RuleOperator Operator, string ValueJson)
{
    public override string ToString() => $"{Field} {Operator} {ValueJson}";
}

public sealed record RuleDefinition(
    string Id, string Name, string Description, string Severity, bool Active, bool Archived,
    int Version, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, string Mode,
    IReadOnlyList<RuleCondition> Conditions)
{
    public long? LastFiredNs { get; init; }
    public bool CombineAll => Mode is not "or";
}

/// <summary>Everything a rule can inspect. Missing data is null and evaluates to unknown.</summary>
public sealed record RuleEventContext(
    AuditEventKind? EventKind = null, string? Role = null, string? Database = null, string? ApplicationName = null,
    IPAddress? ClientIp = null, string? Command = null, string? PgauditClass = null, string? ObjectName = null,
    bool? HasWhere = null, string? MaskedSql = null, long? AffectedRows = null, bool? SensitiveObject = null,
    IReadOnlyCollection<SqlAction>? ClassificationActions = null);

public sealed class RuleConflictException(string message) : Exception(message);

public static class RuleTemplates
{
    /// <summary>Builds the five built-in rules. Trusted addresses become /32 (or /128) CIDRs of the unknown-address rule.</summary>
    public static IReadOnlyList<RuleDefinition> Defaults(IReadOnlyCollection<System.Net.IPAddress> trustedAddresses, DateTimeOffset now)
    {
        var cidrs = trustedAddresses.Select(a => (a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).GetAddressBytes().Length == 4 ? $"{a}/32" : $"{a}/128").ToArray();
        return
        [
            new("unknown-address", "Неизвестный IP", "подключение с адреса вне доверенного списка", "low",
                cidrs.Length > 0, false, 0, now, now, RuleEngine.ModeAll,
                [
                    new RuleCondition(RuleField.EventKind, RuleOperator.InList, JsonSerializer.Serialize<string[]>(["Connection", "LoginFailure"])),
                    new RuleCondition(RuleField.ClientIp, RuleOperator.NotInCidr, JsonSerializer.Serialize(cidrs))
                ]),
            new("drop-or-truncate", "DROP/TRUNCATE", "удаление или очистка объектов", "high", true, false, 0, now, now, RuleEngine.ModeAny,
                [
                    new RuleCondition(RuleField.ClassificationAction, RuleOperator.HasLabel, nameof(SqlAction.Drop)),
                    new RuleCondition(RuleField.ClassificationAction, RuleOperator.HasLabel, nameof(SqlAction.Truncate)),
                    new RuleCondition(RuleField.Command, RuleOperator.InList, JsonSerializer.Serialize(new[]
                        { "TRUNCATE TABLE", "DROP TABLE", "DROP SCHEMA", "DROP INDEX", "DROP VIEW", "DROP SEQUENCE", "DROP DATABASE",
                          "DROP FUNCTION", "DROP PROCEDURE", "DROP TRIGGER", "DROP OWNED", "DROP MATERIALIZED VIEW" }))
                ]),
            new("role-or-privilege-change", "Изменение ролей и прав", "создание и изменение ролей, выдача и отзыв прав", "high", true, false, 0, now, now, RuleEngine.ModeAny,
                [
                    new RuleCondition(RuleField.ClassificationAction, RuleOperator.HasLabel, nameof(SqlAction.RoleChange)),
                    new RuleCondition(RuleField.ClassificationAction, RuleOperator.HasLabel, nameof(SqlAction.PrivilegeChange)),
                    new RuleCondition(RuleField.Command, RuleOperator.InList, JsonSerializer.Serialize(new[]
                        { "CREATE ROLE", "ALTER ROLE", "DROP ROLE", "ALTER ROLE SET", "GRANT", "REVOKE",
                          "ALTER DEFAULT PRIVILEGES", "REASSIGN OWNED" }))
                ]),
            new("wide-update", "UPDATE без WHERE", "изменение всех строк таблицы", "medium", true, false, 0, now, now, RuleEngine.ModeAll,
                [new RuleCondition(RuleField.ClassificationAction, RuleOperator.HasLabel, nameof(SqlAction.WideUpdate))]),
            new("wide-delete", "DELETE без WHERE", "удаление всех строк таблицы", "medium", true, false, 0, now, now, RuleEngine.ModeAll,
                [new RuleCondition(RuleField.ClassificationAction, RuleOperator.HasLabel, nameof(SqlAction.WideDelete))]),
        ];
    }
}

public static class RuleEngine
{
    public const int MaxActiveRules = 100;
    public const int MaxConditions = 20;
    public const int MaxNameLength = 120;
    public const int MaxDescriptionLength = 1000;
    public const int MaxIdLength = 64;
    public const int MaxStringValueLength = 512;
    public const int MaxListItems = 100;
    public const string ModeAll = "and";
    public const string ModeAny = "or";
    public static readonly string[] Severities = ["low", "medium", "high"];

    public static bool FieldSupports(RuleField field, RuleOperator op) => (field, op) switch
    {
        (RuleField.EventKind, RuleOperator.Equals) or (RuleField.EventKind, RuleOperator.NotEquals) or (RuleField.EventKind, RuleOperator.InList) => true,
        (RuleField.MaskedSql, RuleOperator.Contains) or (RuleField.MaskedSql, RuleOperator.Equals) => true,
        (RuleField.ClientIp, RuleOperator.Equals) or (RuleField.ClientIp, RuleOperator.InList)
            or (RuleField.ClientIp, RuleOperator.InCidr) or (RuleField.ClientIp, RuleOperator.NotInCidr) => true,
        (RuleField.HasWhere, RuleOperator.Equals) or (RuleField.SensitiveObject, RuleOperator.Equals) => true,
        (RuleField.AffectedRows, RuleOperator.Equals) or (RuleField.AffectedRows, RuleOperator.NotEquals)
            or (RuleField.AffectedRows, RuleOperator.Greater) or (RuleField.AffectedRows, RuleOperator.GreaterOrEqual)
            or (RuleField.AffectedRows, RuleOperator.Less) or (RuleField.AffectedRows, RuleOperator.LessOrEqual) => true,
        (RuleField.ClassificationAction, RuleOperator.HasLabel) => true,
        (RuleField.Role or RuleField.Database or RuleField.ApplicationName or RuleField.ObjectName, RuleOperator.Equals)
            or (RuleField.Role or RuleField.Database or RuleField.ApplicationName or RuleField.ObjectName, RuleOperator.NotEquals)
            or (RuleField.Role or RuleField.Database or RuleField.ApplicationName or RuleField.ObjectName, RuleOperator.InList)
            or (RuleField.Role or RuleField.Database or RuleField.ApplicationName or RuleField.ObjectName, RuleOperator.Contains) => true,
        (RuleField.Command or RuleField.PgauditClass, RuleOperator.Equals)
            or (RuleField.Command or RuleField.PgauditClass, RuleOperator.NotEquals)
            or (RuleField.Command or RuleField.PgauditClass, RuleOperator.InList) => true,
        _ => false
    };

    /// <summary>Validates and normalizes a condition; returns an error message or null when valid.</summary>
    public static string? ValidateCondition(RuleCondition condition, out RuleCondition normalized)
    {
        normalized = condition;
        if (!FieldSupports(condition.Field, condition.Operator))
            return $"оператор не поддерживается полем {condition.Field}";
        try
        {
            switch (condition.Field)
            {
                case RuleField.EventKind:
                {
                    var kinds = ParseListOrSingle(condition.ValueJson);
                    if (kinds.Count is < 1 or > MaxListItems) return "список пуст или слишком длинный";
                    foreach (var kind in kinds)
                        if (!Enum.TryParse<AuditEventKind>(kind, true, out _)) return $"неизвестный тип события: {kind}";
                    normalized = kinds.Count == 1
                        ? condition with { ValueJson = JsonSerializer.Serialize(Enum.Parse<AuditEventKind>(kinds[0], true).ToString()) }
                        : condition with { ValueJson = JsonSerializer.Serialize(kinds.Select(k => Enum.Parse<AuditEventKind>(k, true).ToString()) ) };
                    return null;
                }
                case RuleField.Role or RuleField.Database or RuleField.ApplicationName or RuleField.ObjectName or RuleField.MaskedSql:
                {
                    var text = ParseString(condition.ValueJson, out var isList);
                    if (isList)
                    {
                        if (text.Count is < 1 or > MaxListItems) return "список пуст или слишком длинный";
                        if (text.Any(item => item.Length > MaxStringValueLength)) return $"значение длиннее {MaxStringValueLength} символов";
                    }
                    else if (text[0].Length is < 1 or > MaxStringValueLength) return $"значение пустое или длиннее {MaxStringValueLength} символов";
                    return null;
                }
                case RuleField.Command or RuleField.PgauditClass:
                {
                    var items = ParseListOrSingle(condition.ValueJson);
                    if (items.Count is < 1 or > MaxListItems) return "список пуст или слишком длинный";
                    foreach (var item in items)
                        if (item.Length is < 1 or > MaxStringValueLength || item.Any(char.IsControl)) return "недопустимое значение";
                    var upper = items.Select(item => item.ToUpperInvariant()).ToList();
                    normalized = condition with { ValueJson = upper.Count == 1 ? JsonSerializer.Serialize(upper[0]) : JsonSerializer.Serialize(upper) };
                    return null;
                }
                case RuleField.ClientIp:
                {
                    var items = ParseListOrSingle(condition.ValueJson);
                    // An empty NotInCidr list means "no trusted ranges" and is valid; other operators need values.
                    if (items.Count > MaxListItems || (items.Count == 0 && condition.Operator != RuleOperator.NotInCidr))
                        return "список пуст или слишком длинный";
                    var parsed = new List<string>(items.Count);
                    foreach (var item in items)
                    {
                        if (condition.Operator is RuleOperator.InCidr or RuleOperator.NotInCidr)
                        {
                            if (!TryParseCidr(item, out var network, out var prefix) || prefix < 0)
                                return $"некорректный CIDR: {item}";
                            parsed.Add(FormattableString.Invariant($"{network}/{prefix}"));
                        }
                        else if (!IPAddress.TryParse(item, out var address) || item.Contains('%'))
                            return $"некорректный IP: {item}";
                        else parsed.Add(address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : item);
                    }
                    normalized = condition with { ValueJson = parsed.Count == 1 ? JsonSerializer.Serialize(parsed[0]) : JsonSerializer.Serialize(parsed) };
                    return null;
                }
                case RuleField.HasWhere or RuleField.SensitiveObject:
                {
                    if (condition.ValueJson is not "true" and not "false") return "ожидается true или false";
                    return null;
                }
                case RuleField.AffectedRows:
                {
                    if (!long.TryParse(condition.ValueJson, out var rows) || rows < 0) return "ожидается целое число строк";
                    normalized = condition with { ValueJson = rows.ToString(System.Globalization.CultureInfo.InvariantCulture) };
                    return null;
                }
                case RuleField.ClassificationAction:
                {
                    if (!Enum.TryParse<SqlAction>(condition.ValueJson, out var action)) return $"неизвестная метка: {condition.ValueJson}";
                    normalized = condition with { ValueJson = action.ToString() };
                    return null;
                }
            }
            return "неизвестное поле";
        }
        catch (JsonException) { return "некорректное значение условия"; }
        catch (FormatException) { return "некорректное значение условия"; }
    }

    /// <summary>Validates a whole rule definition; returns an error message or null when valid.</summary>
    public static string? ValidateRule(RuleDefinition rule)
    {
        if (string.IsNullOrWhiteSpace(rule.Id) || rule.Id.Length > MaxIdLength || rule.Id.Any(char.IsWhiteSpace) || rule.Id.Any(char.IsControl))
            return "идентификатор правила: 1–64 символа без пробелов";
        if (string.IsNullOrWhiteSpace(rule.Name) || rule.Name.Length > MaxNameLength) return $"название: 1–{MaxNameLength} символов";
        if (rule.Description.Length > MaxDescriptionLength) return $"описание длиннее {MaxDescriptionLength} символов";
        if (!Severities.Contains(rule.Severity)) return "критичность: low, medium или high";
        if (rule.Mode is not (ModeAll or ModeAny)) return "режим объединения: and или or";
        if (rule.Conditions.Count is < 1 or > MaxConditions) return $"условий должно быть от 1 до {MaxConditions}";
        foreach (var condition in rule.Conditions)
            if (ValidateCondition(condition, out _) is { } error) return error;
        return null;
    }

    public enum RuleOutcome { Fired, NotFired, Unknown }

    public static bool Evaluate(RuleDefinition rule, RuleEventContext context) => EvaluateOutcome(rule, context) == RuleOutcome.Fired;

    public static RuleOutcome EvaluateOutcome(RuleDefinition rule, RuleEventContext context)
    {
        var result = rule.CombineAll ? Tri.True : Tri.False;
        foreach (var condition in rule.Conditions)
        {
            var value = EvaluateCondition(condition, context);
            if (rule.CombineAll)
            {
                if (value == Tri.False) return RuleOutcome.NotFired;
                if (value == Tri.Unknown) result = Tri.Unknown;
            }
            else
            {
                if (value == Tri.True) return RuleOutcome.Fired;
                if (value == Tri.Unknown) result = Tri.Unknown;
            }
        }
        return result switch
        {
            Tri.True => RuleOutcome.Fired,
            Tri.False => RuleOutcome.NotFired,
            _ => RuleOutcome.Unknown
        };
    }

    private enum Tri { False, Unknown, True }

    private static Tri Of(bool value) => value ? Tri.True : Tri.False;

    private static Tri EvaluateCondition(RuleCondition condition, RuleEventContext context)
    {
        try
        {
            switch (condition.Field)
            {
                case RuleField.EventKind:
                {
                    if (context.EventKind is not { } kind) return Tri.Unknown;
                    var expected = ParseListOrSingle(condition.ValueJson).Select(k => Enum.Parse<AuditEventKind>(k, true)).ToHashSet();
                    return condition.Operator switch
                    {
                        RuleOperator.Equals => Of(kind == Single(expected)),
                        RuleOperator.NotEquals => Of(kind != Single(expected)),
                        RuleOperator.InList => Of(expected.Contains(kind)),
                        _ => Tri.Unknown
                    };
                }
                case RuleField.Role or RuleField.Database or RuleField.ApplicationName or RuleField.ObjectName or RuleField.MaskedSql
                    or RuleField.Command or RuleField.PgauditClass:
                {
                    var actual = FieldText(condition.Field, context);
                    if (actual is null) return Tri.Unknown;
                    var items = ParseListOrSingle(condition.ValueJson);
                    return condition.Operator switch
                    {
                        RuleOperator.Equals => Of(actual == items[0]),
                        RuleOperator.NotEquals => Of(actual != items[0]),
                        RuleOperator.InList => Of(items.Contains(actual)),
                        RuleOperator.Contains => Of(actual.Contains(items[0], StringComparison.Ordinal)),
                        _ => Tri.Unknown
                    };
                }
                case RuleField.ClientIp:
                {
                    if (context.ClientIp is not { } address) return Tri.Unknown;
                    var normalized = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
                    var items = ParseListOrSingle(condition.ValueJson);
                    return condition.Operator switch
                    {
                        RuleOperator.Equals => Of(IPAddress.Parse(items[0]).Equals(normalized)),
                        RuleOperator.InList => Of(items.Any(item => IPAddress.Parse(item).Equals(normalized))),
                        RuleOperator.InCidr => Of(items.Any(item => InCidr(normalized, item))),
                        RuleOperator.NotInCidr => Of(items.All(item => !InCidr(normalized, item))),
                        _ => Tri.Unknown
                    };
                }
                case RuleField.HasWhere:
                    return context.HasWhere is { } hasWhere ? Of(hasWhere == (condition.ValueJson == "true")) : Tri.Unknown;
                case RuleField.SensitiveObject:
                    return context.SensitiveObject is { } sensitive ? Of(sensitive == (condition.ValueJson == "true")) : Tri.Unknown;
                case RuleField.AffectedRows:
                {
                    if (context.AffectedRows is not { } rows) return Tri.Unknown;
                    var expected = long.Parse(condition.ValueJson, System.Globalization.CultureInfo.InvariantCulture);
                    return condition.Operator switch
                    {
                        RuleOperator.Equals => Of(rows == expected),
                        RuleOperator.NotEquals => Of(rows != expected),
                        RuleOperator.Greater => Of(rows > expected),
                        RuleOperator.GreaterOrEqual => Of(rows >= expected),
                        RuleOperator.Less => Of(rows < expected),
                        RuleOperator.LessOrEqual => Of(rows <= expected),
                        _ => Tri.Unknown
                    };
                }
                case RuleField.ClassificationAction:
                {
                    if (context.ClassificationActions is not { Count: > 0 } actions) return Tri.Unknown;
                    var label = Enum.Parse<SqlAction>(condition.ValueJson, true);
                    return actions.Contains(label) ? Tri.True : Tri.False;
                }
            }
            return Tri.Unknown;
        }
        catch (Exception error) when (error is JsonException or FormatException or ArgumentException)
        {
            // A stored rule that no longer parses never fires; validation prevents such writes.
            return Tri.Unknown;
        }
    }

    private static AuditEventKind Single(ICollection<AuditEventKind> kinds) => kinds.Single();

    private static string? FieldText(RuleField field, RuleEventContext context) => field switch
    {
        RuleField.Role => context.Role,
        RuleField.Database => context.Database,
        RuleField.ApplicationName => context.ApplicationName,
        RuleField.ObjectName => context.ObjectName,
        RuleField.MaskedSql => context.MaskedSql,
        RuleField.Command => context.Command is null ? null : context.Command.ToUpperInvariant(),
        RuleField.PgauditClass => context.PgauditClass,
        _ => null
    };

    private static List<string> ParseListOrSingle(string json)
    {
        if (json.StartsWith('['))
        {
            var items = JsonSerializer.Deserialize<List<string>>(json);
            return items ?? [];
        }
        if (json.StartsWith('"')) return [JsonSerializer.Deserialize<string>(json) ?? ""];
        return [json];
    }

    private static List<string> ParseString(string json, out bool isList)
    {
        isList = json.StartsWith('[');
        if (isList) return JsonSerializer.Deserialize<List<string>>(json) ?? [];
        return [ParseListOrSingle(json)[0]];
    }

    internal static bool TryParseCidr(string text, out IPAddress network, out int prefix)
    {
        network = IPAddress.None;
        prefix = -1;
        var slash = text.IndexOf('/');
        if (slash <= 0) return false;
        if (!IPAddress.TryParse(text[..slash], out var parsed) || text[..slash].Contains('%')) return false;
        network = parsed;
        if (!int.TryParse(text[(slash + 1)..], out prefix) || prefix < 0) return false;
        var bytes = network.GetAddressBytes();
        return prefix <= bytes.Length * 8;
    }

    internal static bool InCidr(IPAddress address, string cidr)
    {
        if (!TryParseCidr(cidr, out var network, out var prefix)) return false;
        var addressBytes = address.GetAddressBytes();
        var networkBytes = network.GetAddressBytes();
        if (addressBytes.Length != networkBytes.Length) return false;
        var full = prefix / 8;
        for (var i = 0; i < full; i++)
            if (addressBytes[i] != networkBytes[i]) return false;
        if (prefix % 8 is var remainder && remainder != 0)
        {
            var mask = (byte)(0xFF << (8 - remainder));
            if ((addressBytes[full] & mask) != (networkBytes[full] & mask)) return false;
        }
        return true;
    }
}
