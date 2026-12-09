using System.Net;

namespace Auditor;

public enum AuditEventKind { Connection = 1, Disconnection, LoginFailure, Statement }

public sealed record AuditEvent(string Id, long TimestampNs, AuditEventKind Kind, string? Role, string Database,
    IPAddress? Client, string? SessionId, string? Command, string? ObjectName, string? Classification)
{
    public string? ApplicationName { get; init; }
    public string? PgAuditClass { get; init; }
    public string? SessionKey { get; init; }
    public string? MaskedSql { get; init; }
    public string? SqlMaskStatus { get; init; }
    public string? SqlFingerprint { get; init; }
    public int? NormalizationVersion { get; init; }
    public bool? HasWhere { get; init; }
    public long? AffectedRows { get; init; }
    public string? ClassificationActions { get; init; }
    public bool? SensitiveObject { get; init; }
    public DateTimeOffset OccurredAt => DateTimeOffset.UnixEpoch.AddTicks(TimestampNs / 100);
    public string KindLabel => Label(Kind);
    public static string Label(AuditEventKind kind) => kind switch
    {
        AuditEventKind.Connection => "Подключение",
        AuditEventKind.Disconnection => "Завершение сеанса",
        AuditEventKind.LoginFailure => "Ошибка входа",
        _ => "Действие pgAudit"
    };
}

// This type is short-lived input for normalization and rules; the store accepts AuditEvent instead.
public sealed record AuditEventContext(string Identity, long TimestampNs, AuditEventKind Kind, string? Role, string Database,
    IPAddress? Client, string? SessionId, string? Command, string? ObjectName, string? Sql)
{
    public string? ApplicationName { get; init; }
    public string? PgAuditClass { get; init; }
    public string? VerifiedSessionId { get; init; }
    public long? AffectedRows { get; init; }
}
