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

    public string? PanelUser => section["Panel:User"];
    public string? PanelPasswordFile => section["Panel:PasswordFile"];
    public bool PanelConfigured => PanelUser is { Length: > 0 } && PanelPasswordFile is { Length: > 0 };

    public async Task<string?> ReadPanelPasswordAsync(CancellationToken ct)
    {
        if (!PanelConfigured) return null;
        try { return (await File.ReadAllTextAsync(PanelPasswordFile!, ct)).TrimEnd('\r', '\n'); }
        catch (Exception) when (!ct.IsCancellationRequested) { return null; }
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
