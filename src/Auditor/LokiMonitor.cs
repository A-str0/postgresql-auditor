namespace Auditor;

public sealed class LokiMonitor(ProfileState state, AuditorOptions options, AuditStore store, AuditRules rules, ILogger<LokiMonitor> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var loki = options.Loki;
        using var http = loki is null ? null : new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            BaseAddress = loki.Url, Timeout = TimeSpan.FromSeconds(6), MaxResponseContentBufferSize = 32 * 1024 * 1024
        };
        var client = loki is not null && http is not null ? new LokiClient(http, loki.Source) : null;
        var nextPrune = DateTimeOffset.MinValue;
        while (!stoppingToken.IsCancellationRequested)
        {
            if (DateTimeOffset.UtcNow >= nextPrune)
            {
                nextPrune = DateTimeOffset.UtcNow.AddHours(1);
                try { await store.PruneAsync(stoppingToken); }
                catch (Exception) when (!stoppingToken.IsCancellationRequested)
                {
                    logger.LogWarning("Could not apply SQLite retention.");
                }
            }
            var delay = TimeSpan.FromSeconds(5);
            if (state.Current.Lease is { } lease)
            {
                if (loki is null || client is null) state.PublishLoki(lease, "notConfigured", "Источник Loki не задан.");
                else if (!loki.Matches(lease.Profile)) state.PublishLoki(lease, "notMatched", "Настроенный поток Loki не относится к выбранному хосту/порту.");
                else
                {
                    using var ct = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, lease.Cancelled);
                    using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct.Token);
                    budget.CancelAfter(TimeSpan.FromSeconds(25));
                    try
                    {
                        var poller = new HistoryPoller(client, store, loki.HistoryKey(lease.Profile), lease.Profile.Database, HistoryWindow.Default,
                            () => (DateTimeOffset.UtcNow.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100, rules);
                        var result = await poller.RunOnceAsync(budget.Token);
                        state.PublishLoki(lease, result.Status, result.Detail);
                        if (result.CatchingUp) delay = TimeSpan.FromMilliseconds(250);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                    catch (OperationCanceledException) when (budget.IsCancellationRequested)
                    {
                        state.PublishLoki(lease, "incomplete", "Превышено время на чтение окна Loki.");
                    }
                }
            }
            await Task.Delay(delay, stoppingToken);
        }
    }
}
