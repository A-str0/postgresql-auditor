using Auditor;

public sealed class ProfileStateTests
{
    private static ConnectionProfile Profile(string database, string password = "correct") => new("localhost", 5432, database, "observer", password);
    private static readonly PostgresSnapshot Snapshot = new([], new(true), DateTimeOffset.UnixEpoch);
    private static readonly CancellationToken None = CancellationToken.None;

    [Fact]
    public async Task InvalidCandidateKeepsActiveProfile()
    {
        var state = new ProfileState((p, _) => p.Password == "correct" ? Task.CompletedTask : Task.FromException(new IOException()));
        Assert.True(await state.TryActivateAsync(Profile("existing"), None));
        Assert.False(await state.TryActivateAsync(Profile("candidate", "incorrect"), None));
        Assert.Equal("existing", state.Current.Lease!.Profile.Database);
    }

    [Fact]
    public async Task NewTargetClearsPreviousSnapshotAndRejectsLateResults()
    {
        var state = new ProfileState((_, _) => Task.CompletedTask);
        await state.TryActivateAsync(Profile("first"), None);
        var previous = state.Current.Lease!;
        state.PublishPostgres(previous, Snapshot);
        await state.TryActivateAsync(Profile("second"), None);
        Assert.True(previous.Cancelled.IsCancellationRequested);
        Assert.Null(state.Current.Snapshot);
        Assert.NotEqual(previous.Profile.TargetKey, state.Current.Lease!.Profile.TargetKey);
        state.PublishPostgres(previous, Snapshot);
        Assert.Null(state.Current.Snapshot);
    }

    [Fact]
    public async Task StartupFailureIsDistinctFromNotConfiguredAndCannotReplaceActiveProfile()
    {
        var state = new ProfileState((_, _) => Task.CompletedTask);
        Assert.Equal("notConfigured", state.Current.Postgres.Status);
        state.PublishStartupPostgresUnavailable();
        Assert.Equal("unavailable", state.Current.Postgres.Status);
        Assert.True(await state.TryActivateAsync(Profile("example"), None));
        state.PublishPostgres(state.Current.Lease!, Snapshot);
        state.PublishStartupPostgresUnavailable();
        Assert.Equal("available", state.Current.Postgres.Status);
    }

    [Fact]
    public async Task FailureMarksLastSnapshotStale()
    {
        var state = new ProfileState((_, _) => Task.CompletedTask);
        await state.TryActivateAsync(Profile("example"), None);
        var lease = state.Current.Lease!;
        state.PublishPostgres(lease, Snapshot);
        state.PublishPostgres(lease, null);
        Assert.Equal(Snapshot, state.Current.Snapshot);
        Assert.Equal("unavailable", state.Current.Postgres.Status);
        Assert.Equal(DateTimeOffset.UnixEpoch, state.Current.Postgres.LastSuccess);
    }
}
