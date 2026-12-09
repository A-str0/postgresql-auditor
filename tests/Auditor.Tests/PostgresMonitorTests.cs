using Auditor;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;

public sealed class PostgresMonitorTests
{
    private static readonly CancellationToken None = CancellationToken.None;
    private static readonly PrivilegeSnapshot Catalog = new([], [], [], []);

    [Fact]
    public void CoverageObservesLogStatementNextToAuditSettings()
    {
        var observed = PostgresSource.EvaluateCoverage(true, "jsonlog", "receipt,authentication,authorization",
            "on", "ddl,role,write", true, "mod");
        Assert.True(observed.AuditSettingsObserved);
        Assert.Equal("mod", observed.LogStatementObserved);
        var all = PostgresSource.EvaluateCoverage(true, "jsonlog", "all", "on", "all", true, "all");
        Assert.True(all.AuditSettingsObserved);
        Assert.Equal("all", all.LogStatementObserved);
        // log_statement outside the expected all/mod set keeps the observed value but fails confirmation.
        var unsupported = PostgresSource.EvaluateCoverage(true, "jsonlog", "all", "on", "all", true, "none");
        Assert.Null(unsupported.AuditSettingsObserved);
        Assert.Equal("none", unsupported.LogStatementObserved);
        var unreadable = PostgresSource.EvaluateCoverage(true, "stderr", null, null, null, false, null);
        Assert.Null(unreadable.AuditSettingsObserved);
        Assert.Null(unreadable.LogStatementObserved);
    }

    [Fact]
    public async Task CatalogRefreshKeepsItsOwnCadenceAndKeepsLastSnapshotOnFailure()
    {
        var now = DateTimeOffset.UtcNow;
        var state = await PostgresMonitor.RefreshCatalogAsync(PostgresMonitor.CatalogState.Initial, now, _ => Task.FromResult(Catalog), None);
        Assert.Same(Catalog, state.Snapshot);
        Assert.Equal(now, state.ReadAt);
        Assert.Null(state.Problem);
        Assert.Equal(now + PostgresMonitor.CatalogInterval, state.NextRead);

        // Before the next due time no read is attempted at all.
        var unchanged = await PostgresMonitor.RefreshCatalogAsync(state, now + PostgresMonitor.CatalogInterval - TimeSpan.FromSeconds(1),
            _ => Task.FromException<PrivilegeSnapshot>(new IOException()), None);
        Assert.Same(state, unchanged);

        var later = now + PostgresMonitor.CatalogInterval + TimeSpan.FromSeconds(1);
        var failed = await PostgresMonitor.RefreshCatalogAsync(state, later,
            _ => Task.FromException<PrivilegeSnapshot>(new IOException("catalog unavailable")), None);
        Assert.Same(Catalog, failed.Snapshot);
        Assert.Equal(now, failed.ReadAt);
        Assert.NotNull(failed.Problem);
        Assert.Equal(later + PostgresMonitor.CatalogInterval, failed.NextRead);

        var recovered = await PostgresMonitor.RefreshCatalogAsync(failed, later + PostgresMonitor.CatalogInterval,
            _ => Task.FromResult(Catalog), None);
        Assert.Null(recovered.Problem);
        Assert.Equal(later + PostgresMonitor.CatalogInterval, recovered.ReadAt);
    }

    [DemoPostgresFact]
    public async Task SessionsRefreshFasterThanTheCatalogWithSeparateSnapshotTimes()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(80));
        var ct = timeout.Token;
        var port = int.Parse(Environment.GetEnvironmentVariable("DEMO_POSTGRES_PORT") ?? "15432");
        var profile = new ConnectionProfile("127.0.0.1", port, "demo", "demo_observer", "demo-observer");
        var source = new PostgresSource(SslMode.Disable);
        var state = new ProfileState(source.ProbeAsync);
        var options = new AuditorOptions(new ConfigurationBuilder().Build());
        Assert.True(await state.TryActivateAsync(profile, ct));
        using var monitor = new PostgresMonitor(state, source, options, NullLogger<PostgresMonitor>.Instance);
        await monitor.StartAsync(ct);
        try
        {
            async Task<DateTimeOffset> WaitCatalogAsync(DateTimeOffset? previous)
            {
                while (state.Current.Snapshot?.PrivilegesReadAt is not { } readAt || readAt == previous)
                    await Task.Delay(100, ct);
                return state.Current.Snapshot!.PrivilegesReadAt!.Value;
            }
            var firstCatalog = await WaitCatalogAsync(null);
            var sessionTimes = new HashSet<DateTimeOffset>();
            var problems = new List<string?>();
            while (state.Current.Snapshot?.PrivilegesReadAt is not { } readAt || readAt <= firstCatalog)
            {
                if (state.Current.Snapshot is { } snapshot)
                {
                    sessionTimes.Add(snapshot.ReadAt);
                    problems.Add(snapshot.PrivilegesProblem);
                }
                await Task.Delay(500, ct);
            }
            // Sessions poll every 5 s while the catalog refreshes only every 30 s, with its own timestamp.
            Assert.True(sessionTimes.Count >= 3, $"session snapshots between catalog reads: {sessionTimes.Count}");
            Assert.All(problems, problem => Assert.Null(problem));
            Assert.NotNull(state.Current.Snapshot?.Privileges);
        }
        finally { await monitor.StopAsync(CancellationToken.None); }
    }

    [DemoPostgresFact]
    public async Task ReusesBackendAcrossPollsAndReleasesItOnProfileChangeOrFailure()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = timeout.Token;
        var port = int.Parse(Environment.GetEnvironmentVariable("DEMO_POSTGRES_PORT") ?? "15432");
        var profile = new ConnectionProfile("127.0.0.1", port, "demo", "demo_observer", "demo-observer");
        var source = new PostgresSource(SslMode.Disable);
        var state = new ProfileState(source.ProbeAsync);
        var options = new AuditorOptions(new ConfigurationBuilder().Build());
        await using var inspector = new NpgsqlConnection($"Host=127.0.0.1;Port={port};Database=demo;Username=demo_observer;Password=demo-observer;SSL Mode=Disable;GSS Encryption Mode=Disable;Pooling=false");
        await inspector.OpenAsync(ct);
        Assert.True(await state.TryActivateAsync(profile, ct));
        using var monitor = new PostgresMonitor(state, source, options, NullLogger<PostgresMonitor>.Instance);
        await monitor.StartAsync(ct);
        try
        {
            var firstRead = await NextRead(null);
            var firstPid = Assert.Single(await MonitorPids());
            var secondRead = await NextRead(firstRead);
            Assert.Equal(firstPid, Assert.Single(await MonitorPids()));

            await using (var terminate = new NpgsqlCommand("SELECT pg_terminate_backend($1, 1000)", inspector))
            {
                terminate.Parameters.AddWithValue(firstPid);
                Assert.Equal(true, await terminate.ExecuteScalarAsync(ct));
            }
            while (state.Current.Postgres.Status != "unavailable") await Task.Delay(50, ct);
            var recoveredRead = await NextRead(secondRead);
            var recoveredPid = Assert.Single(await MonitorPids());
            Assert.NotEqual(firstPid, recoveredPid);

            Assert.True(await state.TryActivateAsync(profile, ct));
            await NextRead(recoveredRead);
            Assert.NotEqual(recoveredPid, Assert.Single(await MonitorPids()));
        }
        finally { await monitor.StopAsync(CancellationToken.None); }
        while ((await MonitorPids()).Count > 0) await Task.Delay(50, ct);

        async Task<DateTimeOffset> NextRead(DateTimeOffset? previous)
        {
            while (state.Current.Postgres.LastSuccess is not { } current || current == previous)
                await Task.Delay(50, ct);
            return state.Current.Postgres.LastSuccess!.Value;
        }

        async Task<List<int>> MonitorPids()
        {
            await using var command = new NpgsqlCommand("""
                SELECT pid FROM pg_stat_activity
                WHERE application_name = 'postgres-auditor' AND usename = current_user
                  AND datname = current_database() AND client_addr = inet_client_addr()
                """, inspector);
            var pids = new List<int>();
            await using var rows = await command.ExecuteReaderAsync(ct);
            while (await rows.ReadAsync(ct)) pids.Add(rows.GetInt32(0));
            return pids;
        }
    }
}
