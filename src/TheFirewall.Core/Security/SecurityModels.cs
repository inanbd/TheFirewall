using System.Text.Json.Serialization;
using TheFirewall.Core.Ports;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.Core.Security;

[JsonConverter(typeof(JsonStringEnumConverter<SecuritySeverity>))]
public enum SecuritySeverity
{
    Low,
    Medium,
    High,
}

[JsonConverter(typeof(JsonStringEnumConverter<SecurityCheckState>))]
public enum SecurityCheckState
{
    Passed,
    Failed,

    /// <summary>Could not be checked (the reason is in the finding).</summary>
    Unknown,

    /// <summary>Does not apply here, e.g. Remote Desktop checks when Remote Desktop is off.</summary>
    NotApplicable,
}

/// <summary>Facts about Windows that the service reads (null when they could not be read).</summary>
public sealed class OsSecurityFacts
{
    public bool IsDomainController { get; set; }

    public bool? RdpEnabled { get; set; }

    public int? RdpPort { get; set; }

    /// <summary>Network Level Authentication: people must sign in before a Remote Desktop session starts.</summary>
    public bool? RdpNlaRequired { get; set; }

    /// <summary>Failed sign-ins before a Windows account is locked; 0 means never.</summary>
    public int? LockoutThreshold { get; set; }

    public int? LockoutDurationMinutes { get; set; }

    public int? MinPasswordLength { get; set; }

    /// <summary>The name of the built-in Administrator account (the one with RID 500).</summary>
    public string? AdminName { get; set; }

    public bool? AdminEnabled { get; set; }

    public bool? GuestEnabled { get; set; }

    public bool? Smb1Enabled { get; set; }

    /// <summary>Failed logons are written to the Security log (audit policy "Logon: Failure").</summary>
    public bool? LogonFailureAudited { get; set; }

    /// <summary>Things that could not be read, for the user.</summary>
    public List<string> Problems { get; set; } = [];
}

/// <summary>Everything the checklist looks at.</summary>
public sealed class SecurityFacts
{
    public OsSecurityFacts Os { get; set; } = new();

    /// <summary>Windows Firewall profiles; null when they could not be read.</summary>
    public List<WfProfileStatus>? FirewallProfiles { get; set; }

    public bool ProtectionEnabled { get; set; }

    /// <summary>Ports programs listen on, with who can reach them.</summary>
    public List<ListeningPort> ListeningPorts { get; set; } = [];

    /// <summary>Temporary access is on and at least one person can sign in, so ports can be closed without locking people out.</summary>
    public bool TemporaryAccessReady { get; set; }
}

/// <summary>A one-click fix for a check.</summary>
public sealed class SecurityFix
{
    /// <summary>The button, e.g. "Turn on".</summary>
    public string Label { get; set; } = string.Empty;

    /// <summary>What the fix changes, shown before it is applied.</summary>
    public string Description { get; set; } = string.Empty;

    /// <summary>What could go wrong, for fixes that can lock people out or disconnect them.</summary>
    public string? Warning { get; set; }

    public bool IsRisky => Warning is not null;

    /// <summary>When set, the fix needs a value (e.g. "New port for Remote Desktop").</summary>
    public string? InputLabel { get; set; }

    public string? InputDefault { get; set; }

    /// <summary>When set, the button opens this page in the app instead of changing anything.</summary>
    public string? OpensPage { get; set; }
}

public sealed class SecurityCheck
{
    public string Id { get; set; } = string.Empty;

    /// <summary>The goal, e.g. "Windows Firewall is on".</summary>
    public string Title { get; set; } = string.Empty;

    public SecuritySeverity Severity { get; set; }

    public SecurityCheckState State { get; set; }

    /// <summary>What was found.</summary>
    public string Finding { get; set; } = string.Empty;

    /// <summary>Why it matters.</summary>
    public string Advice { get; set; } = string.Empty;

    /// <summary>Set when the check failed and TheFirewall can fix it.</summary>
    public SecurityFix? Fix { get; set; }
}

public sealed class SecurityReport
{
    public List<SecurityCheck> Checks { get; set; } = [];

    /// <summary>0–100: the share of passed checks, weighted by severity.</summary>
    public int Score { get; set; }

    public int Issues { get; set; }

    public DateTimeOffset CheckedUtc { get; set; }

    public List<string> Problems { get; set; } = [];
}

public sealed class SecurityCheckRequest
{
    /// <summary>Check again instead of returning the last result (when it is recent).</summary>
    public bool Refresh { get; set; }
}

public sealed class SecurityFixRequest
{
    public string CheckId { get; set; } = string.Empty;

    /// <summary>For fixes that need one, e.g. the new port or account name.</summary>
    public string? Value { get; set; }
}

public sealed class SecurityFixResult
{
    public string Message { get; set; } = string.Empty;

    public SecurityReport Report { get; set; } = new();
}

/// <summary>Reads and changes Windows security settings (implemented by the Windows service).</summary>
public interface ISecurityInspector
{
    OsSecurityFacts Gather();

    /// <summary>
    /// Applies a Windows-level fix ("rdp-nla", "rdp-port", "lockout", "password-length", "admin-name", "guest", "smb1",
    /// "audit-logon"). Returns what was done; throws <see cref="InvalidOperationException"/> with a message for the user.
    /// </summary>
    string Fix(string checkId, string? value);
}
