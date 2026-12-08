namespace Auditor;

internal static class PostgresApplicationName
{
    // This client-controlled label is not identity or evidence of privileges.
    internal static string? CompactLabelOrNull(string? value) =>
        value is { Length: > 0 and <= 63 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-') ? value : null;
}
