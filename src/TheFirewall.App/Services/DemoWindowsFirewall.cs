using TheFirewall.Core.Configuration;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.App.Services;

/// <summary>An in-memory Windows Firewall for demo mode and screenshots.</summary>
internal sealed class DemoWindowsFirewall
{
    private readonly List<WfProfileStatus> profiles;
    private readonly List<WfRule> rules = [];
    private readonly List<WfBackupInfo> backups;
    private readonly List<WfLogEntry> log = [];
    private int nextKey;

    public DemoWindowsFirewall(Random random)
    {
        const string logPath = @"C:\Windows\system32\LogFiles\Firewall\pfirewall.log";
        profiles =
        [
            new() { Profile = WfProfile.Domain, Enabled = true, DefaultInboundBlock = true, LogPath = logPath, LogMaxKilobytes = 4096 },
            new() { Profile = WfProfile.Private, Enabled = true, DefaultInboundBlock = true, LogPath = logPath, LogMaxKilobytes = 4096 },
            new() { Profile = WfProfile.Public, IsActive = true, Enabled = true, DefaultInboundBlock = true, LogDropped = true, LogPath = logPath, LogMaxKilobytes = 16384 },
        ];

        const string svchost = @"%SystemRoot%\system32\svchost.exe";
        Add("Remote Desktop - User Mode (TCP-In)", "Remote Desktop", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "3389", program: svchost, service: "TermService");
        Add("Remote Desktop - User Mode (UDP-In)", "Remote Desktop", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Udp, "3389", program: svchost, service: "TermService");
        Add("Remote Desktop - Shadow (TCP-In)", "Remote Desktop", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, program: @"%SystemRoot%\system32\RdpSa.exe", enabled: false);
        Add("File and Printer Sharing (SMB-In)", "File and Printer Sharing", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "445", program: "System", remote: "LocalSubnet");
        Add("File and Printer Sharing (Echo Request - ICMPv4-In)", "File and Printer Sharing", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.IcmpV4, enabled: false);
        Add("File and Printer Sharing (Spooler Service - RPC)", "File and Printer Sharing", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "RPC", program: @"%SystemRoot%\system32\spoolsv.exe", enabled: false);
        Add("Windows Remote Management (HTTP-In)", "Windows Remote Management", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "5985", program: "System", profiles: WfProfile.Domain | WfProfile.Private);
        Add("Windows Remote Management (HTTP-In)", "Windows Remote Management", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "5985", program: "System", remote: "LocalSubnet", profiles: WfProfile.Public);
        Add("Core Networking - Dynamic Host Configuration Protocol (DHCP-In)", "Core Networking", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Udp, "68", program: svchost, service: "dhcp");
        Add("Core Networking - DNS (UDP-Out)", "Core Networking", RuleDirection.Outbound, RuleAction.Allow, WfProtocols.Udp, remotePorts: "53", program: svchost, service: "dnscache");
        Add("Core Networking - IPv6 (IPv6-In)", "Core Networking", RuleDirection.Inbound, RuleAction.Allow, 41, program: "System");
        Add("OpenSSH SSH Server (sshd)", "OpenSSH Server", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "22", program: @"%SystemRoot%\system32\OpenSSH\sshd.exe");
        Add("World Wide Web Services (HTTP Traffic-In)", "World Wide Web Services (HTTP)", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "80", program: "System");
        Add("World Wide Web Services (HTTPS Traffic-In)", "Secure World Wide Web Services (HTTPS)", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "443", program: "System");
        Add("SQL Server", string.Empty, RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "1433", program: @"C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn\sqlservr.exe");
        Add("Block outbound Telnet", string.Empty, RuleDirection.Outbound, RuleAction.Block, WfProtocols.Tcp, remotePorts: "23");
        Add("Node.js JavaScript Runtime", string.Empty, RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Any, program: @"C:\Program Files\nodejs\node.exe", profiles: WfProfile.Private);
        Add("Microsoft Edge (mDNS-In)", "Microsoft Edge", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Udp, "5353", program: @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        Add("Windows Feature Experience Pack", "Windows Feature Experience Pack", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Any, owner: @"NT AUTHORITY\SYSTEM");
        Add("Delivery Optimization (TCP-In)", "Delivery Optimization", RuleDirection.Inbound, RuleAction.Allow, WfProtocols.Tcp, "7680", program: svchost, service: "dosvc");
        Add("TheFirewall_Ban_0000", "TheFirewall", RuleDirection.Inbound, RuleAction.Block, WfProtocols.Any, remote: "45.141.84.10,45.141.84.11,80.94.95.2 and 61 more", ours: true);
        Add("TheFirewall_Port_demo-port-sql_Tcp_Block_0000", "TheFirewall", RuleDirection.Inbound, RuleAction.Block, WfProtocols.Tcp, "1433", remote: "0.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,…", ours: true);
        Add("TheFirewall_Country_0000", "TheFirewall", RuleDirection.Inbound, RuleAction.Block, WfProtocols.Any, remote: "1.0.1.0/24,1.0.2.0/23,…", ours: true);

        var now = DateTimeOffset.UtcNow;
        backups =
        [
            new() { FileName = $"windows-firewall-{now.AddMinutes(-35).ToLocalTime():yyyyMMdd-HHmmss}.wfw", CreatedUtc = now.AddMinutes(-35), SizeBytes = 412_800, Reason = "Before: turn 1 rule(s) off" },
            new() { FileName = $"windows-firewall-{now.AddDays(-2).ToLocalTime():yyyyMMdd-HHmmss}.wfw", CreatedUtc = now.AddDays(-2), SizeBytes = 409_600, Reason = "Before: change the rule \"SQL Server\"" },
            new() { FileName = $"windows-firewall-{now.AddDays(-9).ToLocalTime():yyyyMMdd-HHmmss}.wfw", CreatedUtc = now.AddDays(-9), SizeBytes = 405_504, Reason = "Made by hand" },
        ];

        string[] attackers = ["45.141.84.10", "80.94.95.2", "185.224.128.17", "194.165.16.73", "92.63.197.61", "218.92.0.112", "61.177.172.140", "103.152.79.4"];
        int[] targets = [3389, 3389, 3389, 445, 22, 1433, 5900, 23];
        var time = DateTime.Now;
        for (int i = 0; i < 80; i++)
        {
            time = time.AddSeconds(-random.Next(5, 120));
            bool outgoing = i % 9 == 4;
            log.Add(outgoing
                ? new WfLogEntry
                {
                    Time = time, Action = "ALLOW", Protocol = "UDP", SourceAddress = "10.0.0.5", SourcePort = random.Next(50000, 60000),
                    DestinationAddress = "1.1.1.1", DestinationPort = 53, Direction = "SEND", ProcessId = 1888, Country = "AU",
                }
                : new WfLogEntry
                {
                    Time = time, Action = "DROP", Protocol = "TCP", SourceAddress = attackers[i % attackers.Length], SourcePort = random.Next(1024, 65000),
                    DestinationAddress = "10.0.0.5", DestinationPort = targets[i % targets.Length], Direction = "RECEIVE", ProcessId = 4, Size = 52,
                    Country = new[] { "NL", "RO", "RU", "BG", "RU", "CN", "CN", "ID" }[i % attackers.Length],
                });
        }
    }

    private void Add(string name, string group, RuleDirection direction, RuleAction action, int protocol, string localPorts = "", string remotePorts = "",
        string program = "", string service = "", string remote = "", WfProfile profiles = WfProfile.All, bool enabled = true, string owner = "", bool ours = false) =>
        rules.Add(new WfRule
        {
            Key = $"demo{nextKey++}#0",
            Name = name,
            RawName = name,
            Group = group,
            RawGroup = group,
            Direction = direction,
            Action = action,
            Protocol = protocol,
            LocalPorts = localPorts,
            RemotePorts = remotePorts,
            Program = program,
            Service = service,
            RemoteAddresses = remote,
            Profiles = profiles,
            Enabled = enabled,
            Owner = owner,
            IsTheFirewall = ours,
            Description = ours ? "Managed by TheFirewall." : string.Empty,
        });

    public WfStatus Status() => new()
    {
        Profiles = [.. profiles.Select(p => (WfProfileStatus)Copy(p))],
        LastBackup = backups.FirstOrDefault(),
    };

    public List<WfRule> Rules() => [.. rules];

    public WfLogResponse Log(int limit) => new()
    {
        Entries = [.. log.Take(limit)],
        LogPath = profiles[2].LogPath,
        LoggingDropped = profiles[2].LogDropped,
        LoggingAllowed = profiles[2].LogAllowed,
    };

    public List<WfBackupInfo> Backups() => [.. backups];

    public WfChangeResult SetProfiles(WfProfileChange change)
    {
        foreach (var p in profiles.Where(p => change.Profiles.HasFlag(p.Profile)))
        {
            p.Enabled = change.Enabled ?? p.Enabled;
            p.DefaultInboundBlock = change.DefaultInboundBlock ?? p.DefaultInboundBlock;
            p.DefaultOutboundBlock = change.DefaultOutboundBlock ?? p.DefaultOutboundBlock;
            p.BlockAllInbound = change.BlockAllInbound ?? p.BlockAllInbound;
            p.NotificationsDisabled = change.NotificationsDisabled ?? p.NotificationsDisabled;
            p.LogDropped = change.LogDropped ?? p.LogDropped;
            p.LogAllowed = change.LogAllowed ?? p.LogAllowed;
        }

        return new WfChangeResult { Changed = 1 };
    }

    public WfChangeResult Save(WfRuleEdit edit)
    {
        var result = new WfChangeResult();
        result.Errors.AddRange(edit.Validate());
        if (result.Errors.Count > 0)
        {
            return result;
        }

        var existing = rules.FindIndex(r => r.Key == edit.Key);
        var rule = new WfRule
        {
            Key = existing >= 0 ? rules[existing].Key : $"demo{nextKey++}#0",
            Name = edit.Name,
            RawName = edit.Name,
            Description = edit.Description,
            Group = edit.Group,
            RawGroup = edit.Group,
            Enabled = edit.Enabled,
            Direction = edit.Direction,
            Action = edit.Action,
            Protocol = edit.Protocol,
            LocalPorts = edit.LocalPorts,
            RemotePorts = edit.RemotePorts,
            LocalAddresses = edit.LocalAddresses,
            RemoteAddresses = edit.RemoteAddresses,
            Program = edit.Program,
            Service = edit.Service,
            Profiles = edit.Profiles,
        };
        if (existing >= 0)
        {
            rules[existing] = rule;
        }
        else
        {
            rules.Add(rule);
        }

        result.Changed = 1;
        return result;
    }

    public WfChangeResult Enable(WfRuleEnableRequest request)
    {
        var result = new WfChangeResult();
        foreach (var rule in rules.Where(r => request.Keys.Contains(r.Key) && !r.IsTheFirewall))
        {
            rule.Enabled = request.Enabled;
            result.Changed++;
        }

        return result;
    }

    public WfChangeResult Delete(WfRuleDeleteRequest request) =>
        new() { Changed = rules.RemoveAll(r => request.Keys.Contains(r.Key) && !r.IsTheFirewall) };

    public WfChangeResult SetGroup(WfGroupRequest request)
    {
        foreach (var rule in rules.Where(r => r.RawGroup == request.Group))
        {
            rule.Enabled = request.Enabled;
        }

        return new WfChangeResult { Changed = 1 };
    }

    public WfBackupInfo Backup()
    {
        var now = DateTimeOffset.UtcNow;
        var info = new WfBackupInfo { FileName = $"windows-firewall-{now.ToLocalTime():yyyyMMdd-HHmmss}.wfw", CreatedUtc = now, SizeBytes = 413_000, Reason = "Made by hand" };
        backups.Insert(0, info);
        return info;
    }

    public void DeleteBackup(string fileName) => backups.RemoveAll(b => b.FileName == fileName);

    private static WfProfileStatus Copy(WfProfileStatus p) => new()
    {
        Profile = p.Profile,
        IsActive = p.IsActive,
        Enabled = p.Enabled,
        DefaultInboundBlock = p.DefaultInboundBlock,
        DefaultOutboundBlock = p.DefaultOutboundBlock,
        BlockAllInbound = p.BlockAllInbound,
        NotificationsDisabled = p.NotificationsDisabled,
        LogDropped = p.LogDropped,
        LogAllowed = p.LogAllowed,
        LogPath = p.LogPath,
        LogMaxKilobytes = p.LogMaxKilobytes,
    };
}
