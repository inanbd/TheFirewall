using TheFirewall.Core.Configuration;

namespace TheFirewall.Core.Monitoring;

/// <summary>A failed or successful login detected in a log.</summary>
public sealed record LoginEvent
{
    /// <summary>The client's address; empty when the client is this computer itself (see <see cref="LocalClient"/>).</summary>
    public required string IPAddress { get; init; }

    /// <summary>
    /// Set when the log names the client without an address, e.g. SQL Server's "&lt;local machine&gt;" and
    /// "&lt;named pipe&gt;". Such events are shown in the activity feed but never counted.
    /// </summary>
    public string? LocalClient { get; init; }

    public string? UserName { get; init; }

    public required string Source { get; init; }

    public string SourceId { get; init; } = string.Empty;

    public LoginEventKind Kind { get; init; } = LoginEventKind.Failed;

    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>The text that matched (trimmed), useful for troubleshooting.</summary>
    public string? LogText { get; init; }

    /// <summary>Why a login failed, in the words of the log, e.g. "Password did not match that for the login provided."</summary>
    public string? Detail { get; init; }

    /// <summary>False for failures that say nothing about guessing (e.g. the database was unavailable): shown, but not counted.</summary>
    public bool Counted { get; init; } = true;

    /// <summary>Failed attempts before ban for this source, 0 = global default.</summary>
    public int FailedAttemptsBeforeBan { get; init; }

    /// <summary>How many attempts this event represents.</summary>
    public int Count { get; init; } = 1;
}
