using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Npgsql;

namespace Auditor;

public sealed record LokiOptions(Uri Url, string Source, string PostgresHost, int PostgresPort)
{
    public bool Matches(ConnectionProfile profile) => StringComparer.OrdinalIgnoreCase.Equals(profile.Host, PostgresHost) && profile.Port == PostgresPort;
    public string HistoryKey(ConnectionProfile profile) => PostgresLogParser.Hash(System.Text.Json.JsonSerializer.Serialize(new { profile.TargetKey, Url, Source }));
}

public sealed class AuditorOptions(IConfiguration configuration)
{
    private readonly IConfiguration section = configuration.GetSection("Auditor");
    public string StorePath => section["StorePath"] ?? "auditor.db";
    public AuditRetention Retention => new(section.GetValue("Retention:MaxAgeDays", AuditRetention.Default.MaxAgeDays),
        section.GetValue("Retention:MaxEvents", AuditRetention.Default.MaxEvents));
    public IReadOnlyList<SensitiveTable> SensitiveTables { get; } = configuration.GetSection("Auditor:SensitiveTables").GetChildren().Select(item =>
        new SensitiveTable(RequiredName(item, "Database"), RequiredName(item, "Schema"), RequiredName(item, "Table")))
        .Distinct().ToArray();

    private static string RequiredName(IConfiguration item, string field) =>
        item[field] is { Length: > 0 } value && !value.Any(char.IsControl)
            ? value : throw new InvalidOperationException($"SensitiveTables entry requires a non-empty {field} identifier without control characters.");

    public string? TrustedAddresses => section["TrustedAddresses"];
    public Uri? GrafanaDashboard => Uri.TryCreate(section["Grafana:DashboardUrl"], UriKind.Absolute, out var dashboard) &&
        dashboard.Scheme is "http" or "https" && dashboard.UserInfo.Length == 0 && dashboard.Query.Length == 0 &&
        dashboard.Fragment.Length == 0 ? dashboard : null;
    public string? RawLogExploreLink(LokiOptions loki, AuditEvent auditEvent)
    {
        if (!Uri.TryCreate(section["Grafana:ExploreUrl"], UriKind.Absolute, out var explore) ||
            explore.Scheme is not ("http" or "https") || explore.UserInfo.Length != 0 ||
            explore.Query.Length != 0 || explore.Fragment.Length != 0 ||
            !explore.AbsolutePath.EndsWith("/explore", StringComparison.Ordinal) ||
            section["Grafana:LokiDatasourceUid"] is not { Length: > 0 and <= 40 } uid ||
            !uid.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ||
            !int.TryParse(section["Grafana:OrgId"], NumberStyles.None, CultureInfo.InvariantCulture, out var orgId) || orgId < 1 ||
            !Uri.TryCreate(section["Grafana:LokiUrl"]?.TrimEnd('/') + "/", UriKind.Absolute, out var mappedLoki) ||
            !string.Equals(mappedLoki.AbsoluteUri, loki.Url.AbsoluteUri, StringComparison.Ordinal) ||
            !string.Equals(section["Grafana:LokiSource"], loki.Source, StringComparison.Ordinal)) return null;

        var at = auditEvent.OccurredAt.ToUnixTimeMilliseconds();
        const long radiusMs = 30_000;
        var panes = JsonSerializer.Serialize(new
        {
            audit = new
            {
                datasource = uid,
                queries = new[] { new { refId = "A", datasource = new { type = "loki", uid },
                    expr = LokiClient.StreamSelector(loki.Source), queryType = "range", editorMode = "code" } },
                range = new { from = (at - radiusMs).ToString(CultureInfo.InvariantCulture), to = (at + radiusMs).ToString(CultureInfo.InvariantCulture) }
            }
        });
        return QueryHelpers.AddQueryString(explore.AbsoluteUri, new Dictionary<string, string?>
        {
            ["schemaVersion"] = "1", ["panes"] = panes, ["orgId"] = orgId.ToString(CultureInfo.InvariantCulture)
        });
    }

    public SslMode SslMode => section.GetValue("Postgres:SslMode", SslMode.VerifyFull);

    public LokiOptions? Loki => Uri.TryCreate(section["Loki:Url"]?.TrimEnd('/') + "/", UriKind.Absolute, out var url) &&
        url.Scheme is "http" or "https" && string.IsNullOrEmpty(url.UserInfo) && string.IsNullOrEmpty(url.Query) && string.IsNullOrEmpty(url.Fragment) &&
        section["Loki:Source"] is { Length: > 0 } source && section["Loki:PostgresHost"] is { Length: > 0 } host
        ? new(url, source, host, section.GetValue("Loki:PostgresPort", 5432)) : null;

    public async Task<ConnectionProfile?> StartupProfileAsync(CancellationToken ct)
    {
        if (section["Postgres:Host"] is not { Length: > 0 } host) return null;
        if (section["Postgres:PasswordFile"] is not { Length: > 0 } file)
            throw new InvalidOperationException("A password file is required for unattended PostgreSQL setup.");
        var password = (await File.ReadAllTextAsync(file, ct)).TrimEnd('\r', '\n');
        return new(host, section.GetValue("Postgres:Port", 5432), section["Postgres:Database"] ?? "", section["Postgres:User"] ?? "", password);
    }
}
