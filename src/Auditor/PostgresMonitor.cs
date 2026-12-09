namespace Auditor;

public sealed class PostgresMonitor(ProfileState state, PostgresSource postgres, AuditorOptions options, ILogger<PostgresMonitor> logger) : BackgroundService
{
    private static readonly TimeSpan SessionInterval = TimeSpan.FromSeconds(5);
    // The role/object catalog is far more expensive to read than pg_stat_activity; poll it on its own slower cadence.
    internal static readonly TimeSpan CatalogInterval = TimeSpan.FromSeconds(30);

    internal sealed record CatalogState(PrivilegeSnapshot? Snapshot, DateTimeOffset? ReadAt, string? Problem, DateTimeOffset NextRead)
    {
        public static CatalogState Initial { get; } = new(null, null, null, DateTimeOffset.MinValue);
    }

    /// <summary>
    /// Refreshes the catalog snapshot on its own cadence. A failed read keeps the previous snapshot and session
    /// updates continue; the problem text is surfaced with the snapshot instead of failing the whole poll.
    /// </summary>
    internal static async Task<CatalogState> RefreshCatalogAsync(CatalogState current, DateTimeOffset now,
        Func<CancellationToken, Task<PrivilegeSnapshot>> read, CancellationToken ct)
    {
        if (now < current.NextRead) return current;
        try
        {
            var snapshot = await read(ct);
            return new(snapshot, now, null, now.Add(CatalogInterval));
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return current with
            {
                Problem = "не удалось прочитать каталог прав, показан последний снимок",
                NextRead = now.Add(CatalogInterval)
            };
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        ConnectionProfile? startup = null;
        try { startup = await options.StartupProfileAsync(stoppingToken); }
        catch (Exception) when (!stoppingToken.IsCancellationRequested)
        {
            state.PublishStartupPostgresUnavailable();
            logger.LogWarning("Unattended PostgreSQL profile could not be loaded. Check the password file and options.");
        }
        while (!stoppingToken.IsCancellationRequested)
        {
            var lease = state.Current.Lease;
            if (lease is null && startup is not null)
            {
                if (!await state.TryActivateAsync(startup, stoppingToken))
                {
                    state.PublishStartupPostgresUnavailable();
                    logger.LogWarning("Unattended PostgreSQL profile has not connected; will retry.");
                }
                lease = state.Current.Lease;
            }
            if (lease is not null)
            {
                startup = null;
                using var ct = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, lease.Cancelled);
                var catalog = CatalogState.Initial;
                try
                {
                    await using var connection = await postgres.OpenAsync(lease.Profile, ct.Token);
                    while (!ct.IsCancellationRequested)
                    {
                        var snapshot = await PostgresSource.ReadSessionsAsync(connection, ct.Token);
                        catalog = await RefreshCatalogAsync(catalog, DateTimeOffset.UtcNow,
                            token => PostgresSource.ReadPrivilegesAsync(connection, token), ct.Token);
                        state.PublishPostgres(lease, snapshot with
                        {
                            Privileges = catalog.Snapshot, PrivilegesReadAt = catalog.ReadAt, PrivilegesProblem = catalog.Problem
                        });
                        await Task.Delay(SessionInterval, ct.Token);
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                catch (Exception) { state.PublishPostgres(lease, null); }
                if (lease.Cancelled.IsCancellationRequested) continue;
            }
            await Task.Delay(SessionInterval, stoppingToken);
        }
    }
}
