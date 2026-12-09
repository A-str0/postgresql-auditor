using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Auditor;

public static class PostgresLogParser
{
    public static AuditEventContext? Parse(LogEntry entry) => Parse(entry, out _);

    internal sealed record RejectedAudit(string? Database);

    internal static AuditEventContext? Parse(LogEntry entry, out RejectedAudit? rejectedAudit)
    {
        rejectedAudit = null;
        try
        {
            using var document = JsonDocument.Parse(entry.Line);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            string? Get(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var message = Get("message") ?? "";
            var isAudit = message.StartsWith("AUDIT:", StringComparison.Ordinal);
            if (Get("dbname") is not { Length: > 0 and <= 63 } database || database.Any(char.IsControl))
            {
                if (isAudit) rejectedAudit = new(null);
                return null;
            }
            var timestamp = EventTimestamp(Get("timestamp"), entry.TimestampNs);
            var session = Get("session_id");
            if (session is not { Length: > 0 and <= 40 } || !session.All(c => char.IsAsciiHexDigit(c) || c == '.')) session = null;
            var identity = session is not null && Get("session_start") is { Length: > 0 } start &&
                root.TryGetProperty("line_num", out var lineNumber) && lineNumber.ValueKind == JsonValueKind.Number && lineNumber.TryGetInt64(out var line) && line > 0
                ? FormattableString.Invariant($"session:{start}:{session}:{line}")
                : FormattableString.Invariant($"line:{timestamp}:{Hash(entry.Line)}");
            var sessionStart = Get("session_start");
            if (sessionStart?.EndsWith(" UTC", StringComparison.Ordinal) == true) sessionStart = sessionStart[..^4] + " +00:00";
            var verifiedSession = session is not null && Get("backend_type") == "client backend" &&
                root.TryGetProperty("pid", out var processId) && processId.ValueKind == JsonValueKind.Number && processId.TryGetInt32(out var pid) &&
                DateTimeOffset.TryParseExact(sessionStart, "yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var startedAt) &&
                session == PostgresSessionId.Format(pid, startedAt) ? session : null;
            IPAddress.TryParse(Get("remote_host"), out var client);
            var role = Get("user") is { Length: > 0 and <= 63 } user && !user.Any(char.IsControl) ? user : null;
            var applicationLabel = Get("application_name");
            if (applicationLabel is null && role is not null)
            {
                // PostgreSQL may log the startup label in the authorization message before setting the JSON field.
                var authorization = $"connection authorized: user={role} database={database} application_name=";
                if (message.StartsWith(authorization, StringComparison.Ordinal)) applicationLabel = message[authorization.Length..];
            }
            var application = PostgresApplicationName.CompactLabelOrNull(applicationLabel);
            AuditEventContext Event(AuditEventKind kind, string? command = null, string? name = null, string? sql = null) =>
                new(identity, timestamp, kind, role, database, client, session, command, name, sql)
                {
                    ApplicationName = application,
                    VerifiedSessionId = kind == AuditEventKind.LoginFailure ? null : verifiedSession
                };

            if (message.StartsWith("connection authorized:", StringComparison.Ordinal)) return Event(AuditEventKind.Connection);
            if (message.StartsWith("disconnection:", StringComparison.Ordinal)) return Event(AuditEventKind.Disconnection);
            if (Get("error_severity") == "FATAL" && Get("state_code") is "28P01" or "28000") return Event(AuditEventKind.LoginFailure);
            if (!isAudit) return null;
            var fields = message.StartsWith("AUDIT: ", StringComparison.Ordinal) ? ParseCsv(message.AsSpan(7)) : null;
            if (fields is not { Count: 9 or 10 } || fields[0] is not ("SESSION" or "OBJECT") ||
                !IsUnsigned(fields[1]) || !IsUnsigned(fields[2]) || (fields.Count == 10 && !IsUnsigned(fields[9])))
            {
                rejectedAudit = new(database);
                return null;
            }
            var tag = fields[4];
            var command = tag is { Length: > 0 and <= 50 } && tag.All(c => char.IsAsciiLetterUpper(c) || c == ' ') ? tag : null;
            var obj = fields[6];
            // Store plain object identifiers only, not arbitrary text, signatures, or pgAudit's raw CSV.
            var objectName = obj is { Length: > 0 and <= 190 } && obj.All(c => char.IsLetterOrDigit(c) || c is '_' or '.' or '$') ? obj : null;
            // pgAudit appends an unsigned row count as the optional tenth CSV field (pgaudit.log_rows).
            long? affectedRows = fields.Count == 10 && ulong.TryParse(fields[9], NumberStyles.None, CultureInfo.InvariantCulture, out var rows)
                && rows <= long.MaxValue ? (long)rows : null;
            return Event(AuditEventKind.Statement, command, objectName, fields[7] is "" or "<not logged>" or "<previously logged>" ? null : fields[7]) with
            {
                PgAuditClass = fields[3] is "DDL" or "WRITE" or "ROLE" or "READ" or "FUNCTION" or "MISC" or "MISC_SET" ? fields[3] : null,
                AffectedRows = affectedRows
            };
        }
        catch (JsonException) { return null; }
    }

    private static bool IsUnsigned(string value) => ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out _);

    private static long EventTimestamp(string? text, long fallback)
    {
        if (text is not null && text.EndsWith(" UTC", StringComparison.Ordinal))
            text = text[..^4] + " +00:00";
        if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time))
        {
            var ticks = time.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
            if (ticks <= long.MaxValue / 100 && ticks >= long.MinValue / 100) return ticks * 100;
        }
        return fallback;
    }

    internal static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private static List<string>? ParseCsv(ReadOnlySpan<char> text)
    {
        var fields = new List<string>(9);
        var i = 0;
        while (fields.Count <= 9)
        {
            if (i < text.Length && text[i] == '"')
            {
                i++;
                var field = new StringBuilder();
                var closed = false;
                while (i < text.Length)
                {
                    var c = text[i++];
                    if (c != '"') { field.Append(c); continue; }
                    if (i < text.Length && text[i] == '"') { field.Append('"'); i++; continue; }
                    closed = true;
                    break;
                }
                if (!closed || (i < text.Length && text[i] != ',')) return null;
                fields.Add(field.ToString());
            }
            else
            {
                var start = i;
                while (i < text.Length && text[i] != ',') i++;
                fields.Add(text[start..i].ToString());
            }
            if (i == text.Length) return fields;
            i++;
        }
        return null;
    }
}
