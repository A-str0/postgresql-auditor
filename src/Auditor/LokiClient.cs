using System.Globalization;
using System.Text.Json;

namespace Auditor;

public sealed record LogEntry(long TimestampNs, IReadOnlyDictionary<string, string> Labels, string Line);

public interface ILogSource
{
    Task<IReadOnlyList<LogEntry>> QueryAsync(long startNs, long endNs, int limit, CancellationToken ct);
}

internal sealed class LokiIncompleteResponseException() : Exception("Loki returned an incomplete query result.");

public sealed class LokiClient(HttpClient http, string source) : ILogSource
{
    internal static string StreamSelector(string source) => "{job=\"postgres-audit\",source=" + JsonSerializer.Serialize(source) + "}";

    public async Task<IReadOnlyList<LogEntry>> QueryAsync(long startNs, long endNs, int limit, CancellationToken ct)
    {
        var selector = StreamSelector(source);
        var path = FormattableString.Invariant($"loki/api/v1/query_range?query={Uri.EscapeDataString(selector)}&start={startNs}&end={endNs}&limit={limit}&direction=forward");
        using var response = await http.GetAsync(path, ct);
        response.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(ct));
        var root = document.RootElement;
        var data = root.GetProperty("data");
        if (root.GetProperty("status").GetString() != "success" || data.GetProperty("resultType").GetString() != "streams" ||
            (root.TryGetProperty("warnings", out var warnings) && (warnings.ValueKind != JsonValueKind.Array || warnings.GetArrayLength() > 0)))
            throw new LokiIncompleteResponseException();
        var entries = new List<LogEntry>();
        foreach (var stream in data.GetProperty("result").EnumerateArray())
        {
            var labels = stream.GetProperty("stream").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
            if (!labels.TryGetValue("source", out var label) || label != source ||
                !labels.TryGetValue("job", out var job) || job != "postgres-audit")
                throw new InvalidDataException("Unexpected Loki stream labels.");
            foreach (var value in stream.GetProperty("values").EnumerateArray())
                entries.Add(new(long.Parse(value[0].GetString()!, CultureInfo.InvariantCulture), labels, value[1].GetString()!));
        }
        return entries;
    }
}
