namespace Auditor;

public sealed class LokiMonitor(ProfileState state, AuditorOptions options, AuditStore store, ILogger<LokiMonitor> logger) : BackgroundService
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
        var seeded = false;
        ProfileLease? pollerLease = null;
        HistoryPoller? poller = null;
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
            if (!seeded)
            {
                seeded = true;
                try
                {
                    // Template rules seed once into an empty rules table; the config trusted list moves into the rule.
                    var settings = await store.ReadRuleSettingsAsync(stoppingToken);
                    var trusted = RuleConfiguration.Resolve(options.TrustedAddresses, settings).TrustedAddresses ?? [];
                    await store.SeedDefaultRulesAsync(RuleTemplates.Defaults(trusted, DateTimeOffset.UtcNow), stoppingToken);
                }
                catch (Exception) when (!stoppingToken.IsCancellationRequested)
                {
                    logger.LogWarning("Could not seed default rules.");
                }
            }
            var delay = TimeSpan.FromSeconds(5);
            if (state.Current.Lease is { } lease)
            {
                if (loki is null || client is null) state.PublishLoki(lease, "notConfigured", "источник Loki не задан");
                else if (!loki.Matches(lease.Profile)) state.PublishLoki(lease, "notMatched", "поток Loki не относится к выбранному хосту и порту");
                else
                {
                    if (poller is null || pollerLease != lease)
                    {
                        var sensitive = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        foreach (var table in options.SensitiveTables)
                            if (table.Database == lease.Profile.Database) sensitive.Add($"{table.Schema}.{table.Table}");
                        poller = new HistoryPoller(client, store, loki.HistoryKey(lease.Profile), lease.Profile.Database, HistoryWindow.Default,
                            () => (DateTimeOffset.UtcNow.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100, async ct =>
                                (await store.LoadRulesAsync(ct)).Where(rule => rule.Active && !rule.Archived).ToArray(), sensitive);
                        pollerLease = lease;
                    }
                    using var ct = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, lease.Cancelled);
                    try
                    {
                        var result = await poller.RunOnceAsync(ct.Token, TimeSpan.FromSeconds(25));
                        state.PublishLoki(lease, result.Status, result.Detail, result.ReadSucceeded);
                        if (result.CatchingUp) delay = TimeSpan.FromMilliseconds(250);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                }
            }
            await Task.Delay(delay, stoppingToken);
        }
    }
}
