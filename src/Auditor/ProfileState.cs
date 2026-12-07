using System.Security.Cryptography;
using System.Text.Json;

namespace Auditor;

public sealed class ConnectionProfile(string host, int port, string database, string user, string password)
{
    public string Host { get; } = host.Trim().ToLowerInvariant();
    public int Port { get; } = port;
    public string Database { get; } = database;
    public string User { get; } = user;
    public string Password { get; } = password;
    public string TargetKey => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { Host, Port, Database })));

    public bool IsValid => Uri.CheckHostName(Host) != UriHostNameType.Unknown && !Host.Contains('%') &&
        (Port is >= 1 and <= 65535) && ValidName(Database) && ValidName(User) && Password.Length is > 0 and <= 1024 && !Password.Contains('\0');

    private static bool ValidName(string name) => !string.IsNullOrWhiteSpace(name) && name.Length <= 63 && !name.Any(char.IsControl);
}

public sealed record SourceStatus(string Status, DateTimeOffset? LastSuccess, string? Detail = null);

public sealed class ProfileLease(ConnectionProfile profile)
{
    private readonly CancellationTokenSource cancelled = new();
    public ConnectionProfile Profile { get; } = profile;
    public CancellationToken Cancelled => cancelled.Token;
    internal Task CancelAsync() => cancelled.CancelAsync();
}

public sealed record ProfileView(ProfileLease? Lease, PostgresSnapshot? Snapshot, SourceStatus Postgres, SourceStatus Loki);

public sealed class ProfileState(Func<ConnectionProfile, CancellationToken, Task> probe)
{
    private readonly object gate = new();
    private readonly SemaphoreSlim activation = new(1);
    private ProfileView view = new(null, null, new("notConfigured", null), new("notConfigured", null));
    public ProfileView Current { get { lock (gate) return view; } }

    public async Task<bool> TryActivateAsync(ConnectionProfile candidate, CancellationToken ct)
    {
        if (!candidate.IsValid) return false;
        await activation.WaitAsync(ct);
        try
        {
            try { await probe(candidate, ct); }
            catch (Exception) when (!ct.IsCancellationRequested) { return false; }
            ct.ThrowIfCancellationRequested();
            ProfileLease? previous;
            lock (gate)
            {
                previous = view.Lease;
                view = new(new(candidate), null, new("notChecked", null), new("notChecked", null));
            }
            if (previous is not null) await previous.CancelAsync();
            return true;
        }
        finally { activation.Release(); }
    }

    public void PublishStartupPostgresUnavailable()
    {
        lock (gate)
        {
            if (view.Lease is null)
                view = view with { Postgres = new("unavailable", null, "Не удалось активировать профиль PostgreSQL из настроек запуска.") };
        }
    }

    public void PublishPostgres(ProfileLease lease, PostgresSnapshot? snapshot)
    {
        lock (gate)
        {
            if (view.Lease != lease) return;
            view = snapshot is null
                ? view with { Postgres = new("unavailable", view.Postgres.LastSuccess, "Не удалось прочитать снимок PostgreSQL.") }
                : view with { Snapshot = snapshot, Postgres = new("available", snapshot.ReadAt) };
        }
    }

    public void PublishLoki(ProfileLease lease, string status, string? detail = null, bool readSucceeded = false)
    {
        lock (gate)
        {
            if (view.Lease == lease)
                view = view with { Loki = new(status, readSucceeded ? DateTimeOffset.UtcNow : view.Loki.LastSuccess, detail) };
        }
    }
}
