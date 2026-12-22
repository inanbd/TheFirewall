using System.Text.Json.Serialization;

namespace TheFirewall.Core.Monitoring;

/// <summary>What a SQL Server instance still needs before all of its logins can be shown.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<SqlAuditingState>))]
public enum SqlAuditingState
{
    /// <summary>Everything that is wanted reaches the Windows log (or the instance isn't running).</summary>
    Fine,

    /// <summary>Failed logins are not logged, so attacks can't be seen or stopped.</summary>
    NoFailures,

    /// <summary>Only failed logins are logged (SQL Server's default), so sign-ins can't be shown.</summary>
    NoSuccesses,

    /// <summary>Logging was turned on, but SQL Server only reads the setting when it starts.</summary>
    RestartNeeded,
}

/// <summary>A SQL Server instance on this computer and its "Login auditing" setting.</summary>
public sealed class SqlServerInstance
{
    /// <summary>Both failed and successful logins.</summary>
    public const int AuditEverything = 3;

    /// <summary>What SQL Server uses when nothing is set: failed logins only.</summary>
    public const int DefaultAuditLevel = 2;

    /// <summary>"MSSQLSERVER" for the default instance, otherwise the instance name such as "SQLEXPRESS".</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The Windows service: "MSSQLSERVER" or "MSSQL$SQLEXPRESS".</summary>
    public string ServiceName => ServiceNameOf(Name);

    /// <summary>0 nothing, 1 successful logins, 2 failed logins, 3 both.</summary>
    public int AuditLevel { get; set; } = DefaultAuditLevel;

    /// <summary>When the running SQL Server process started; null when it isn't running.</summary>
    public DateTimeOffset? StartedUtc { get; set; }

    public SqlAuditingState State { get; set; }

    [JsonIgnore]
    public bool LogsFailures => (AuditLevel & 2) != 0;

    [JsonIgnore]
    public bool LogsSuccesses => (AuditLevel & 1) != 0;

    public static string ServiceNameOf(string instance) => instance.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase) ? "MSSQLSERVER" : "MSSQL$" + instance;

    /// <param name="wantSuccesses">Whether the monitor for successful SQL Server sign-ins is on.</param>
    /// <param name="changedUtc">When TheFirewall last changed the instance's setting, if ever.</param>
    public SqlAuditingState Evaluate(bool wantSuccesses, DateTimeOffset? changedUtc)
    {
        if (StartedUtc is not { } started)
        {
            return SqlAuditingState.Fine;
        }

        if (!LogsFailures)
        {
            return SqlAuditingState.NoFailures;
        }

        if (wantSuccesses && !LogsSuccesses)
        {
            return SqlAuditingState.NoSuccesses;
        }

        return changedUtc is { } changed && started < changed ? SqlAuditingState.RestartNeeded : SqlAuditingState.Fine;
    }
}

/// <summary>Turns on logging of every login for an instance, or restarts the instance so that the setting applies.</summary>
public sealed class SqlAuditingRequest
{
    public string Instance { get; set; } = string.Empty;

    /// <summary>True to restart SQL Server (which disconnects everybody for a moment) instead of changing the setting.</summary>
    public bool Restart { get; set; }
}

/// <summary>Reads and changes SQL Server's login auditing (implemented by the Windows service).</summary>
public interface ISqlServerInspector
{
    IReadOnlyList<SqlServerInstance> GetInstances();

    void SetAuditLevel(string instance, int level);

    /// <summary>Restarts the instance and the services that depend on it.</summary>
    void Restart(string instance);
}
