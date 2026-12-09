using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Auditor.Pages;

public sealed class RuleRow(RuleField field, RuleOperator op, string value)
{
    public RuleField Field { get; set; } = field;
    public RuleOperator Operator { get; set; } = op;
    public string Value { get; set; } = value;
}

public sealed record RuleCheckExample(AuditEvent Event, string Why);

public sealed record RuleCheckResult(
    DateTimeOffset Start, DateTimeOffset End, int Checked, int Fired, int NotFired, int Unknown,
    bool Truncated, IReadOnlyList<RuleCheckExample> Examples);

[RequestSizeLimit(32768)]
public sealed class RulesEditModel(AuditStore store, ProfileState state, AuditorOptions options) : PageModel
{
    public string? RuleId { get; private set; }
    public bool Existing { get; private set; }
    public string Name { get; private set; } = "";
    public string Description { get; private set; } = "";
    public string Severity { get; private set; } = "low";
    public bool Active { get; private set; } = true;
    public bool Archived { get; private set; }
    public string Mode { get; private set; } = RuleEngine.ModeAll;
    public int Version { get; private set; }
    public List<RuleRow> Rows { get; private set; } = [new(RuleField.Role, RuleOperator.Equals, "")];
    public string? SavedNotice { get; private set; }
    public string? Error { get; private set; }
    public string? CheckPeriod { get; private set; } = "24h";
    public RuleCheckResult? Check { get; private set; }
    public string? Database { get; private set; }

    public static string FieldLabel(RuleField field) => field switch
    {
        RuleField.EventKind => "тип события",
        RuleField.Role => "роль",
        RuleField.Database => "база",
        RuleField.ApplicationName => "метка приложения",
        RuleField.ClientIp => "IP клиента",
        RuleField.Command => "команда",
        RuleField.PgauditClass => "класс pgAudit",
        RuleField.ObjectName => "объект",
        RuleField.HasWhere => "наличие WHERE",
        RuleField.MaskedSql => "маскированный SQL",
        RuleField.AffectedRows => "число строк",
        RuleField.SensitiveObject => "чувствительный объект",
        _ => "метка классификации"
    };

    public static string OperatorLabel(RuleOperator op) => op switch
    {
        RuleOperator.Equals => "равно",
        RuleOperator.NotEquals => "не равно",
        RuleOperator.InList => "в списке",
        RuleOperator.Contains => "содержит",
        RuleOperator.InCidr => "в CIDR",
        RuleOperator.NotInCidr => "не в CIDR",
        RuleOperator.Greater => ">",
        RuleOperator.GreaterOrEqual => ">=",
        RuleOperator.Less => "<",
        RuleOperator.LessOrEqual => "<=",
        _ => "содержит метку"
    };

    public static IReadOnlyList<RuleOperator> AllowedOperators(RuleField field) =>
        Enum.GetValues<RuleOperator>().Where(op => RuleEngine.FieldSupports(field, op)).ToArray();

    public static bool IsBoolField(RuleField field) => field is RuleField.HasWhere or RuleField.SensitiveObject;
    public static bool IsIntField(RuleField field) => field is RuleField.AffectedRows;

    public async Task<IActionResult> OnGetAsync(string? id, int? copy, CancellationToken ct)
    {
        if (id is null) return Page();
        RuleDefinition? rule;
        try { rule = (await store.LoadRulesAsync(ct)).FirstOrDefault(item => item.Id == id); }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "локальная база недоступна"; return Page(); }
        if (rule is null) { Error = "правило не найдено"; return Page(); }
        Load(rule, copy == 1);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string action, string? id, string name, string description, string severity,
        bool active, bool archived, string mode, int version, string? checkPeriod, CancellationToken ct)
    {
        RuleId = id;
        Existing = id is not null && version > 0;
        (Name, Description, Severity, Active, Archived, Mode, Version, CheckPeriod) =
            (name ?? "", description ?? "", severity, active, archived, mode, version, checkPeriod ?? "24h");
        Rows = ReadRows();
        switch (action)
        {
            case var add when add?.StartsWith("add") == true:
                Rows.Add(new(RuleField.Role, RuleOperator.Equals, ""));
                return Page();
            case var remove when remove?.StartsWith("remove:") == true && int.TryParse(remove["remove:".Length..], out var index):
                if (index >= 0 && index < Rows.Count) Rows.RemoveAt(index);
                return Page();
        }
        if (BuildRule(id, version) is not { } rule) return Page();
        if (action == "check") return await CheckAsync(rule, ct);
        return await SaveAsync(rule, version, ct);
    }

    private List<RuleRow> ReadRows()
    {
        var rows = new List<RuleRow>();
        var form = Request.HasFormContentType ? Request.Form : null;
        for (var i = 0; form is not null; i++)
        {
            if (!form.TryGetValue($"field[{i}]", out var field) || !Enum.TryParse<RuleField>(field, out var parsed)) break;
            Enum.TryParse<RuleOperator>(form[$"op[{i}]"].ToString(), out var op);
            rows.Add(new(parsed, op, form[$"value[{i}]"].ToString()));
        }
        return rows.Count > 0 ? rows : [new(RuleField.Role, RuleOperator.Equals, "")];
    }

    private RuleDefinition? BuildRule(string? id, int version)
    {
        var conditions = new List<RuleCondition>();
        for (var i = 0; i < Rows.Count; i++)
        {
            var row = Rows[i];
            var error = RuleEngine.ValidateCondition(new(row.Field, row.Operator, ToValueJson(row)), out var normalized);
            if (error is not null)
            {
                Error = $"условие {i + 1}: {error}";
                return null;
            }
            conditions.Add(normalized);
        }
        var ruleId = id;
        if (string.IsNullOrWhiteSpace(ruleId)) ruleId = "rule-" + Guid.NewGuid().ToString("N")[..8];
        var rule = new RuleDefinition(ruleId, Name, Description, Severity, Active, Archived, version,
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, Mode, conditions);
        if (RuleEngine.ValidateRule(rule) is { } invalid)
        {
            Error = invalid;
            return null;
        }
        return rule;
    }

    private static string ToValueJson(RuleRow row) => row.Field switch
    {
        RuleField.HasWhere or RuleField.SensitiveObject => row.Value is "true" or "false" ? row.Value : "true",
        RuleField.AffectedRows => row.Value,
        RuleField.ClassificationAction => row.Value,
        RuleField.EventKind or RuleField.Command or RuleField.PgauditClass when row.Operator == RuleOperator.InList
            => JsonSerializer.Serialize(Split(row.Value)),
        RuleField.ClientIp when row.Operator is RuleOperator.InList or RuleOperator.InCidr or RuleOperator.NotInCidr
            => JsonSerializer.Serialize(Split(row.Value)),
        _ => JsonSerializer.Serialize(row.Value)
    };

    private static List<string> Split(string value) =>
        value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList();

    public static string PlainValue(RuleCondition condition)
    {
        try
        {
            if (condition.ValueJson.StartsWith('['))
                return string.Join(", ", JsonSerializer.Deserialize<List<string>>(condition.ValueJson) ?? []);
            if (condition.ValueJson.StartsWith('"'))
                return JsonSerializer.Deserialize<string>(condition.ValueJson) ?? "";
            return condition.ValueJson;
        }
        catch (JsonException) { return condition.ValueJson; }
    }

    private async Task<IActionResult> SaveAsync(RuleDefinition rule, int version, CancellationToken ct)
    {
        try
        {
            await store.SaveRuleAsync(rule, Existing ? version : 0, ct);
            return RedirectToPage("/Rules");
        }
        catch (RuleConflictException conflict) { Error = conflict.Message; }
        catch (ArgumentOutOfRangeException invalid) { Error = invalid.ParamName == "rule" ? invalid.Message : "не удалось сохранить правило"; }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "локальная база недоступна"; }
        return Page();
    }

    private async Task<IActionResult> CheckAsync(RuleDefinition rule, CancellationToken ct)
    {
        var view = state.Current;
        if (view.Lease is not { } lease || options.Loki is not { } loki || !loki.Matches(lease.Profile))
        {
            Error = "проверка недоступна без активного профиля и Loki";
            return Page();
        }
        Database = lease.Profile.Database;
        var hours = CheckPeriod switch { "1h" => 1, "6h" => 6, _ => 24 };
        var end = DateTimeOffset.UtcNow;
        var start = end.AddHours(-hours);
        const int limit = 10_000;
        IReadOnlyList<AuditEvent> events;
        try
        {
            events = await store.ReadRuleCheckEventsAsync(loki.HistoryKey(lease.Profile), lease.Profile.Database,
                AuditDashboardWindow.Nanoseconds(start), AuditDashboardWindow.Nanoseconds(end), limit + 1, ct);
        }
        catch (Exception) when (!ct.IsCancellationRequested) { Error = "локальная база недоступна"; return Page(); }
        var truncated = events.Count > limit;
        if (truncated) events = events.Take(limit).ToArray();
        var (fired, notFired, unknown) = (0, 0, 0);
        var examples = new List<RuleCheckExample>();
        foreach (var item in events)
        {
            switch (RuleEngine.EvaluateOutcome(rule, Context(item)))
            {
                case RuleEngine.RuleOutcome.Fired:
                    fired++;
                    if (examples.Count < 20) examples.Add(new(item, rule.Name));
                    break;
                case RuleEngine.RuleOutcome.NotFired: notFired++; break;
                default: unknown++; break;
            }
        }
        Check = new(start, end, events.Count, fired, notFired, unknown, truncated, examples);
        return Page();
    }

    internal static RuleEventContext Context(AuditEvent item) => new(
        item.Kind, item.Role, item.Database, item.ApplicationName, item.Client, item.Command, item.PgAuditClass,
        item.ObjectName, item.HasWhere, item.MaskedSql, item.AffectedRows, item.SensitiveObject,
        string.IsNullOrEmpty(item.ClassificationActions)
            ? []
            : item.ClassificationActions.Split(',').Select(label => Enum.Parse<SqlAction>(label)).ToArray());

    private void Load(RuleDefinition rule, bool copy)
    {
        RuleId = copy ? null : rule.Id;
        Existing = !copy;
        (Name, Description, Severity, Mode) = (rule.Name, rule.Description, rule.Severity, rule.Mode);
        Active = copy ? false : rule.Active;
        Archived = false;
        Version = copy ? 0 : rule.Version;
        Rows = rule.Conditions.Select(condition => new RuleRow(condition.Field, condition.Operator, PlainValue(condition))).ToList();
    }
}
