using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Firewall;
using TheFirewall.Core.Monitoring;
using TheFirewall.Core.Platform;
using TheFirewall.Core.Service;

namespace TheFirewall.Core.Tests;

public class SqlServerAuditingTests
{
    private static readonly DateTimeOffset Started = new(2026, 11, 20, 8, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(2, true, SqlAuditingState.NoSuccesses)]  // SQL Server's default
    [InlineData(2, false, SqlAuditingState.Fine)]        // the user turned the sign-in monitor off
    [InlineData(3, true, SqlAuditingState.Fine)]
    [InlineData(1, true, SqlAuditingState.NoFailures)]
    [InlineData(0, false, SqlAuditingState.NoFailures)]
    public void What_an_instance_still_needs(int auditLevel, bool wantSuccesses, SqlAuditingState expected)
    {
        var instance = new SqlServerInstance { Name = "SQLEXPRESS", AuditLevel = auditLevel, StartedUtc = Started };
        Assert.Equal(expected, instance.Evaluate(wantSuccesses, changedUtc: null));
        instance.StartedUtc = null;
        Assert.Equal(SqlAuditingState.Fine, instance.Evaluate(wantSuccesses, changedUtc: null));
    }

    [Fact]
    public void A_change_needs_a_restart_until_the_instance_started_after_it()
    {
        var instance = new SqlServerInstance { Name = "MSSQLSERVER", AuditLevel = 3, StartedUtc = Started };
        Assert.Equal(SqlAuditingState.RestartNeeded, instance.Evaluate(true, Started.AddHours(1)));
        instance.StartedUtc = Started.AddHours(2);
        Assert.Equal(SqlAuditingState.Fine, instance.Evaluate(true, Started.AddHours(1)));
        Assert.Equal("MSSQLSERVER", instance.ServiceName);
        Assert.Equal("MSSQL$SHOP", SqlServerInstance.ServiceNameOf("SHOP"));
    }

    [Fact]
    public async Task Turning_on_auditing_goes_through_a_restart()
    {
        using var dir = new TempDirectory();
        using var http = new HttpClient();
        var coordinator = new FirewallCoordinator(new FirewallPaths(dir.Path), new InMemoryFirewallBackend(), [], NullLoggerFactory.Instance, http, "1.0.0-test");
        await coordinator.StartAsync(TestContext.Current.CancellationToken);
        try
        {
            var fake = new FakeSqlServer();
            coordinator.SqlServers = fake;
            Assert.Equal(SqlAuditingState.NoSuccesses, Assert.Single(coordinator.GetSqlServers()).State);
            Assert.DoesNotContain(coordinator.GetStatus().Warnings, w => w.Contains("SQL Server", StringComparison.Ordinal));

            var changed = await coordinator.ChangeSqlAuditingAsync(new SqlAuditingRequest { Instance = "SHOP" }, TestContext.Current.CancellationToken);
            Assert.Equal((3, SqlAuditingState.RestartNeeded), (fake.Instance.AuditLevel, Assert.Single(changed).State));

            var restarted = await coordinator.ChangeSqlAuditingAsync(new SqlAuditingRequest { Instance = "SHOP", Restart = true }, TestContext.Current.CancellationToken);
            Assert.Equal(SqlAuditingState.Fine, Assert.Single(restarted).State);

            // Without failed logins in the log the server is unprotected, which the dashboard says.
            fake.Instance.AuditLevel = 0;
            coordinator.GetSqlServers();
            Assert.Contains(coordinator.GetStatus().Warnings, w => w.Contains("SQL Server (SHOP) doesn't write failed logins", StringComparison.Ordinal));
        }
        finally
        {
            await coordinator.DisposeAsync();
        }
    }

    private sealed class FakeSqlServer : ISqlServerInspector
    {
        public SqlServerInstance Instance { get; } = new() { Name = "SHOP", StartedUtc = DateTimeOffset.UtcNow.AddDays(-1) };

        public IReadOnlyList<SqlServerInstance> GetInstances() => [Instance];

        public void SetAuditLevel(string instance, int level) => Instance.AuditLevel = level;

        public void Restart(string instance) => Instance.StartedUtc = DateTimeOffset.UtcNow.AddSeconds(1);
    }
}

[SupportedOSPlatform("windows")] // only the XML is used here, which works everywhere
public class TrayStartupTaskTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void The_task_keeps_its_program_and_whether_it_is_on(bool enabled)
    {
        const string app = @"C:\Program Files\R&D <tools>\TheFirewall.exe";
        var xml = TrayStartupTask.BuildXml(app, enabled);
        Assert.Contains(@"<WorkingDirectory>", xml, StringComparison.Ordinal);
        Assert.Contains("<Arguments>--tray</Arguments>", xml, StringComparison.Ordinal);
        Assert.Equal(new TrayStartupTask.Registration(enabled, app), TrayStartupTask.Parse(xml));
    }
}
