namespace Auditor;

public sealed class PostgresMonitor(ProfileState state, PostgresSource postgres, AuditorOptions options, ILogger<PostgresMonitor> logger) : BackgroundService
{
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
                try
                {
                    await using var connection = await postgres.OpenAsync(lease.Profile, ct.Token);
                    while (!ct.IsCancellationRequested)
                    {
                        state.PublishPostgres(lease, await PostgresSource.ReadSessionsAsync(connection, ct.Token));
                        await Task.Delay(TimeSpan.FromSeconds(5), ct.Token);
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                catch (Exception) { state.PublishPostgres(lease, null); }
                if (lease.Cancelled.IsCancellationRequested) continue;
            }
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}
