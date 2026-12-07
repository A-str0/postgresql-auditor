using Auditor;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;

public sealed class PostgresMonitorTests
{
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
