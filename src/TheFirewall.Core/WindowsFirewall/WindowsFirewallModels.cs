using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using TheFirewall.Core.Configuration;

namespace TheFirewall.Core.WindowsFirewall;

/// <summary>Windows Firewall network profile (the values match NET_FW_PROFILE_TYPE2).</summary>
[Flags]
[JsonConverter(typeof(JsonStringEnumConverter<WfProfile>))]
public enum WfProfile
{
    None = 0,
    Domain = 1,
    Private = 2,
    Public = 4,
    All = Domain | Private | Public,
}

/// <summary>Settings of one network profile.</summary>
public sealed class WfProfileStatus
{
    public WfProfile Profile { get; set; }

    /// <summary>True when this computer is connected to a network of this type right now.</summary>
    public bool IsActive { get; set; }

    public bool Enabled { get; set; }

    /// <summary>Incoming connections that no rule allows are blocked (the Windows default).</summary>
    public bool DefaultInboundBlock { get; set; } = true;

    /// <summary>Outgoing connections that no rule allows are blocked (Windows allows them by default).</summary>
    public bool DefaultOutboundBlock { get; set; }

    /// <summary>"Block all incoming connections, including those in the list of allowed apps".</summary>
    public bool BlockAllInbound { get; set; }

    /// <summary>Windows does not notify the user when a program is blocked.</summary>
    public bool NotificationsDisabled { get; set; }

    public bool LogDropped { get; set; }

    public bool LogAllowed { get; set; }

    public string LogPath { get; set; } = string.Empty;

    public int LogMaxKilobytes { get; set; }
}

public sealed class WfStatus
{
    public List<WfProfileStatus> Profiles { get; set; } = [];

    /// <summary>Set when Group Policy or another product controls some settings, so local changes may not apply.</summary>
    public string? PolicyWarning { get; set; }

    public WfBackupInfo? LastBackup { get; set; }

    public string? Error { get; set; }
}

/// <summary>Changes to one or more profiles; null leaves a setting as it is.</summary>
public sealed class WfProfileChange
{
    public WfProfile Profiles { get; set; }

    public bool? Enabled { get; set; }

    public bool? DefaultInboundBlock { get; set; }

    public bool? DefaultOutboundBlock { get; set; }

    public bool? BlockAllInbound { get; set; }

    public bool? NotificationsDisabled { get; set; }

    public bool? LogDropped { get; set; }

    public bool? LogAllowed { get; set; }

    /// <summary>Only logging changes: they are harmless and need no backup.</summary>
    [JsonIgnore]
    public bool IsLoggingOnly => Enabled is null && DefaultInboundBlock is null && DefaultOutboundBlock is null &&
                                 BlockAllInbound is null && NotificationsDisabled is null;
}

/// <summary>A rule in Windows Firewall (any rule, not only TheFirewall's).</summary>
public sealed class WfRule
{
    /// <summary>Identifies the rule even when several rules share a name (see <see cref="WfRuleKey"/>).</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>Readable name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The name as stored, e.g. "@FirewallAPI.dll,-28775".</summary>
    public string RawName { get; set; } = string.Empty;

    public string Description { get; set; } = string.Empty;

    public string Group { get; set; } = string.Empty;

    public string RawGroup { get; set; } = string.Empty;

    public bool Enabled { get; set; }

    public RuleDirection Direction { get; set; }

    public RuleAction Action { get; set; }

    /// <summary>IANA protocol number; 256 means any protocol.</summary>
    public int Protocol { get; set; } = WfProtocols.Any;

    public string LocalPorts { get; set; } = string.Empty;

    public string RemotePorts { get; set; } = string.Empty;

    public string LocalAddresses { get; set; } = string.Empty;

    public string RemoteAddresses { get; set; } = string.Empty;

    public string Program { get; set; } = string.Empty;

    public string Service { get; set; } = string.Empty;

    public WfProfile Profiles { get; set; } = WfProfile.All;

    public string IcmpTypes { get; set; } = string.Empty;

    /// <summary>Package SID when the rule belongs to a Microsoft Store app.</summary>
    public string AppPackageId { get; set; } = string.Empty;

    /// <summary>Account the rule is limited to (e.g. NT AUTHORITY\SYSTEM), if any.</summary>
    public string Owner { get; set; } = string.Empty;

    /// <summary>Created by TheFirewall; such rules are managed on its other pages and rewritten automatically.</summary>
    public bool IsTheFirewall { get; set; }
}

/// <summary>A new rule (empty <see cref="Key"/>) or the new state of an existing one.</summary>
public sealed class WfRuleEdit
{
    public string? Key { get; set; }

    public string Name { get; set; } = string.Empty;

    public string Description { get; set; } = string.Empty;

    /// <summary>Group as stored (keep the raw value to leave the group unchanged).</summary>
    public string Group { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;

    public RuleDirection Direction { get; set; }

    public RuleAction Action { get; set; } = RuleAction.Block;

    public int Protocol { get; set; } = WfProtocols.Any;

    public string LocalPorts { get; set; } = string.Empty;

    public string RemotePorts { get; set; } = string.Empty;

    public string LocalAddresses { get; set; } = string.Empty;

    public string RemoteAddresses { get; set; } = string.Empty;

    public string Program { get; set; } = string.Empty;

    public string Service { get; set; } = string.Empty;

    public WfProfile Profiles { get; set; } = WfProfile.All;

    /// <summary>Problems that would make Windows reject the rule; empty when it can be saved.</summary>
    public List<string> Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(Name))
        {
            errors.Add("A name is required.");
        }

        if (Protocol is < 0 or > 256)
        {
            errors.Add("The protocol number must be between 0 and 255.");
        }

        bool ports = Protocol is WfProtocols.Tcp or WfProtocols.Udp;
        foreach (var (label, value) in new[] { ("Local ports", LocalPorts), ("Remote ports", RemotePorts) })
        {
            if (WfProtocols.IsAny(value))
            {
                continue;
            }

            if (!ports)
            {
                errors.Add($"{label} can only be set for TCP or UDP.");
            }
            else if (!WfProtocols.ValidPortList(value, allowKeywords: label == "Local ports"))
            {
                errors.Add($"{label}: use numbers and ranges such as 80, 443, 8000-8100.");
            }
        }

        if (Profiles == WfProfile.None)
        {
            errors.Add("Choose at least one network type.");
        }

        return errors;
    }
}

public sealed class WfRuleEnableRequest
{
    public List<string> Keys { get; set; } = [];

    public bool Enabled { get; set; }
}

public sealed class WfRuleDeleteRequest
{
    public List<string> Keys { get; set; } = [];
}

public sealed class WfGroupRequest
{
    /// <summary>The group as stored (<see cref="WfRule.RawGroup"/>).</summary>
    public string Group { get; set; } = string.Empty;

    public bool Enabled { get; set; }
}

/// <summary>Result of a change: how many rules it affected and any problems.</summary>
public sealed class WfChangeResult
{
    public int Changed { get; set; }

    public List<string> Errors { get; set; } = [];

    public WfBackupInfo? Backup { get; set; }
}

public sealed class WfBackupInfo
{
    public string FileName { get; set; } = string.Empty;

    public DateTimeOffset CreatedUtc { get; set; }

    public long SizeBytes { get; set; }

    /// <summary>Why it was made, e.g. "Before: delete 2 rules".</summary>
    public string Reason { get; set; } = string.Empty;
}

public sealed class WfBackupRequest
{
    public string FileName { get; set; } = string.Empty;
}

public sealed class WfLogRequest
{
    public int Limit { get; set; } = 1000;
}

public sealed class WfLogEntry
{
    public DateTime Time { get; set; }

    /// <summary>"DROP" or "ALLOW".</summary>
    public string Action { get; set; } = string.Empty;

    public string Protocol { get; set; } = string.Empty;

    public string SourceAddress { get; set; } = string.Empty;

    public int? SourcePort { get; set; }

    public string DestinationAddress { get; set; } = string.Empty;

    public int? DestinationPort { get; set; }

    /// <summary>"RECEIVE" (incoming) or "SEND" (outgoing).</summary>
    public string Direction { get; set; } = string.Empty;

    public int? ProcessId { get; set; }

    public int? Size { get; set; }

    /// <summary>Country of the remote address, if known.</summary>
    public string? Country { get; set; }

    [JsonIgnore]
    public bool IsIncoming => Direction.Equals("RECEIVE", StringComparison.OrdinalIgnoreCase);

    [JsonIgnore]
    public string DirectionText => IsIncoming ? "In" : "Out";

    /// <summary>The other side of the connection.</summary>
    [JsonIgnore]
    public string RemoteAddress => IsIncoming ? SourceAddress : DestinationAddress;
}

public sealed class WfLogResponse
{
    public List<WfLogEntry> Entries { get; set; } = [];

    public string LogPath { get; set; } = string.Empty;

    public bool LoggingDropped { get; set; }

    public bool LoggingAllowed { get; set; }

    public string? Error { get; set; }
}

/// <summary>Manages Windows Firewall itself (implemented by the Windows service).</summary>
public interface IWindowsFirewallManager
{
    WfStatus GetStatus();

    WfChangeResult SetProfiles(WfProfileChange change);

    List<WfRule> GetRules();

    WfChangeResult SaveRule(WfRuleEdit edit);

    WfChangeResult SetEnabled(WfRuleEnableRequest request);

    WfChangeResult DeleteRules(WfRuleDeleteRequest request);

    WfChangeResult SetGroup(WfGroupRequest request);

    WfLogResponse ReadLog(int limit);

    List<WfBackupInfo> GetBackups();

    WfBackupInfo CreateBackup(string reason);

    WfChangeResult RestoreBackup(string fileName);

    void DeleteBackup(string fileName);
}

public static class WfProtocols
{
    public const int IcmpV4 = 1;
    public const int Tcp = 6;
    public const int Udp = 17;
    public const int IcmpV6 = 58;
    public const int Any = 256;

    public static string Name(int protocol) => protocol switch
    {
        Any => "Any",
        Tcp => "TCP",
        Udp => "UDP",
        IcmpV4 => "ICMPv4",
        IcmpV6 => "ICMPv6",
        2 => "IGMP",
        41 => "IPv6",
        47 => "GRE",
        _ => protocol.ToString(CultureInfo.InvariantCulture),
    };

    public static bool IsAny(string? value) => string.IsNullOrWhiteSpace(value) || value.Trim() is "*" or "Any";

    /// <summary>Port keywords Windows accepts for local ports.</summary>
    public static readonly IReadOnlySet<string> PortKeywords = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "RPC", "RPC-EPMap", "IPHTTPS", "IPHTTPSIn", "IPHTTPSOut", "Teredo", "Ply2Disc", "mDNS", "DHCP", "CORTANA_OUT",
    };

    public static bool ValidPortList(string value, bool allowKeywords)
    {
        foreach (var token in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (allowKeywords && PortKeywords.Contains(token))
            {
                continue;
            }

            var parts = token.Split('-', StringSplitOptions.TrimEntries);
            if (parts.Length is < 1 or > 2 ||
                !parts.All(p => int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out int n) && n is >= 0 and <= 65535))
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>
/// Windows Firewall does not require rule names to be unique (Windows itself has many rules with the same name), so rules
/// are identified by a fingerprint of their stored properties plus a counter for identical rules.
/// </summary>
public static class WfRuleKey
{
    /// <summary>Fingerprint of a rule's stored properties (the enabled state is left out so switching a rule keeps its key).</summary>
    public static string Fingerprint(string rawName, int direction, int action, int protocol, string? localPorts, string? remotePorts,
        string? localAddresses, string? remoteAddresses, string? program, string? service, string? rawGroup, int profiles, string? appPackageId)
    {
        var text = string.Join('\u001f', rawName, direction, action, protocol, localPorts, remotePorts, localAddresses, remoteAddresses,
            program, service, rawGroup, profiles, appPackageId);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..20];
    }

    /// <summary>Assigns keys in enumeration order: the first rule with a fingerprint gets "#0", an identical one "#1", ...</summary>
    public sealed class Counter
    {
        private readonly Dictionary<string, int> seen = new(StringComparer.Ordinal);

        public string Next(string fingerprint)
        {
            seen.TryGetValue(fingerprint, out int count);
            seen[fingerprint] = count + 1;
            return $"{fingerprint}#{count}";
        }
    }
}

/// <summary>Reads Windows Firewall log files (pfirewall.log, W3C extended format).</summary>
public static class FirewallLogParser
{
    private static readonly string[] DefaultFields =
        ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port", "size", "tcpflags", "tcpsyn", "tcpack", "tcpwin",
         "icmptype", "icmpcode", "info", "path", "pid"];

    /// <summary>Field names from the "#Fields:" header line, or the standard ones.</summary>
    public static string[] ReadFields(IEnumerable<string> headerLines)
    {
        foreach (var raw in headerLines)
        {
            // Log files use CRLF line endings; the trailing \r must not become part of the last field name.
            var line = raw.Trim();
            if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
            {
                return line["#Fields:".Length..].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            }
        }

        return DefaultFields;
    }

    public static List<WfLogEntry> Parse(IEnumerable<string> lines, string[]? fields = null)
    {
        fields ??= DefaultFields;
        int Index(string name) => Array.FindIndex(fields, f => f.Equals(name, StringComparison.OrdinalIgnoreCase));
        int date = Index("date"), time = Index("time"), action = Index("action"), protocol = Index("protocol");
        int srcIp = Index("src-ip"), dstIp = Index("dst-ip"), srcPort = Index("src-port"), dstPort = Index("dst-port");
        int size = Index("size"), path = Index("path"), pid = Index("pid");

        var result = new List<WfLogEntry>();
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string? Get(int index) => index >= 0 && index < parts.Length && parts[index] != "-" ? parts[index] : null;
            if (!DateTime.TryParseExact($"{Get(date)} {Get(time)}", "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var when))
            {
                continue;
            }

            result.Add(new WfLogEntry
            {
                Time = when,
                Action = Get(action) ?? string.Empty,
                Protocol = Get(protocol) ?? string.Empty,
                SourceAddress = Get(srcIp) ?? string.Empty,
                DestinationAddress = Get(dstIp) ?? string.Empty,
                SourcePort = Number(Get(srcPort)),
                DestinationPort = Number(Get(dstPort)),
                Size = Number(Get(size)),
                Direction = Get(path) ?? string.Empty,
                ProcessId = Number(Get(pid)),
            });
        }

        return result;
    }

    private static int? Number(string? text) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int value) ? value : null;
}
