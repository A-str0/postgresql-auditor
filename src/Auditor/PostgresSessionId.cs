namespace Auditor;

internal static class PostgresSessionId
{
    // PostgreSQL %c encodes the process start in whole Unix seconds and the backend PID, in hexadecimal.
    internal static string? Format(int pid, DateTimeOffset startedAt) =>
        pid > 0 && startedAt.ToUnixTimeSeconds() is >= 0 and <= uint.MaxValue
            ? $"{startedAt.ToUnixTimeSeconds():x}.{pid:x}" : null;

    internal static string HistoryKey(string scope, string sessionId) => PostgresLogParser.Hash(scope + ":" + sessionId);
}
