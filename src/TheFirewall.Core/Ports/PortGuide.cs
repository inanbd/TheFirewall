using System.Text.Json.Serialization;

namespace TheFirewall.Core.Ports;

/// <summary>What happens when a port is closed to everyone outside the whitelist and the local network.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<PortAdviceLevel>))]
public enum PortAdviceLevel
{
    /// <summary>Nothing that is normally used from outside depends on it.</summary>
    SafeToClose,

    /// <summary>Something may use it from outside, such as a website or a program on another computer.</summary>
    CheckFirst,

    /// <summary>It may be how the administrator reaches this computer, or how the computer stays on the network.</summary>
    KeepReachable,
}

/// <summary>Advice about closing a port.</summary>
/// <param name="Level">Whether it can be closed without side effects.</param>
/// <param name="About">What the port is for, in one sentence.</param>
/// <param name="IfClosed">What changes when it is closed.</param>
public sealed record PortAdvice(PortAdviceLevel Level, string About, string IfClosed)
{
    /// <summary>Product names that keep their capital in the middle of a sentence.</summary>
    private static readonly string[] Names = ["Remote Desktop", "Windows", "L2TP"];

    /// <summary><see cref="IfClosed"/> as the rest of a sentence, for example after "If you close it:".</summary>
    public string IfClosedInSentence => IfClosed.Length == 0 || Names.Any(n => IfClosed.StartsWith(n, StringComparison.Ordinal))
        ? IfClosed
        : char.ToLowerInvariant(IfClosed[0]) + IfClosed[1..];
}

/// <summary>
/// Knows what common Windows and server ports are for and what closing them does. Works from the program and services
/// behind the port first and from the port number second, so a moved Remote Desktop port is still recognised.
/// </summary>
public static class PortGuide
{
    /// <summary>First port of the range Windows picks from for its own remote administration services.</summary>
    private const int FirstDynamicPort = 49152;

    /// <param name="port">The port.</param>
    /// <param name="all">Every listening port, to tell for example whether this computer is a VPN server.</param>
    public static PortAdvice Describe(ListeningPort port, IReadOnlyCollection<ListeningPort>? all = null)
    {
        var advice = Find(port, all ?? []);
        if (port.OutsideConnections.Count > 0 && advice.Level == PortAdviceLevel.SafeToClose)
        {
            // Normally unused from outside, but somebody is connected now.
            advice = advice with { Level = PortAdviceLevel.CheckFirst };
        }

        return advice;
    }

    /// <summary>"203.0.113.7, 198.51.100.4 and 3 more", or null when nobody outside is connected.</summary>
    public static string? ConnectedText(ListeningPort port, int shown = 3) => port.OutsideConnections.Count == 0
        ? null
        : PortReachability.DescribeAddresses(string.Join(",", port.OutsideConnections), shown);

    private static PortAdvice Find(ListeningPort port, IReadOnlyCollection<ListeningPort> all)
    {
        bool tcp = !port.Protocol.Equals("UDP", StringComparison.OrdinalIgnoreCase);
        bool Service(params string[] names) => port.ServiceNames.Any(s => names.Contains(s, StringComparer.OrdinalIgnoreCase));
        bool Program(params string[] names) => port.ProcessName is { } p && names.Any(n => p.StartsWith(n, StringComparison.OrdinalIgnoreCase));

        // ---- Ways into this computer
        if (Service("TermService") || (port.Port == 3389 && !Service("RemoteAccess")))
        {
            return tcp
                ? new(PortAdviceLevel.KeepReachable, "Remote Desktop: how you see and control this computer from elsewhere.",
                    "Nobody outside your local network and whitelist can use Remote Desktop any more, and that may include you. Safer: choose Manage and allow only the addresses you connect from.")
                : new(PortAdviceLevel.CheckFirst, "The faster UDP channel of Remote Desktop.",
                    "Remote Desktop keeps working through its TCP port, but can feel slower.");
        }

        if (Service("sshd") || Program("sshd") || (tcp && port.Port == 22))
        {
            return new(PortAdviceLevel.KeepReachable, "SSH: remote command line and file copies.",
                "Nobody outside your local network and whitelist can use SSH any more. If that is how you manage this computer, choose Manage and allow only your own addresses.");
        }

        if (Program("winvnc", "tvnserver", "vncserver", "uvnc") || (tcp && port.Port is >= 5900 and <= 5903))
        {
            return new(PortAdviceLevel.KeepReachable, "VNC: remote control of this computer's screen.",
                "Nobody outside your local network and whitelist can control this computer with VNC any more. Safer: choose Manage and allow only your own addresses.");
        }

        if (Program("TeamViewer", "AnyDesk", "rustdesk", "ScreenConnect", "SRService", "SplashtopStreamer"))
        {
            return new(PortAdviceLevel.CheckFirst, $"{port.ProcessName}: remote support.",
                "It normally keeps working through the maker's own servers, but direct connections stop and it can become slower.");
        }

        if (Service("Dhcp") || (!tcp && port.Port is 68 or 546))
        {
            return new(PortAdviceLevel.KeepReachable, "DHCP: how this computer gets its network address.",
                "This computer could lose its network connection when its address runs out.");
        }

        if (Service("DHCPServer") || (!tcp && port.Port == 67))
        {
            return new(PortAdviceLevel.KeepReachable, "DHCP server: gives network addresses to other computers.",
                "Other computers on your network could stop getting an address.");
        }

        bool vpnServer = all.Append(port).Any(p => p.ServiceNames.Contains("RemoteAccess", StringComparer.OrdinalIgnoreCase) || p.Port is 1701 or 1723);
        if (Service("RemoteAccess") || Program("openvpn", "wireguard") || port.Port is 1701 or 1723 or 1194 or 51820)
        {
            return new(PortAdviceLevel.KeepReachable, "VPN: lets people connect to this network from outside.",
                "Nobody can connect through this VPN any more. If you reach this computer through it, you lose access.");
        }

        if (Service("IKEEXT") || (!tcp && port.Port is 500 or 4500))
        {
            return vpnServer
                ? new(PortAdviceLevel.KeepReachable, "IPsec: key exchange for the VPN server on this computer.",
                    "L2TP and IKEv2 VPN connections to this computer stop working.")
                : new(PortAdviceLevel.SafeToClose, "IPsec: only used by VPN servers. Windows listens here even when there is none, and no VPN server is running on this computer.",
                    "Nothing, unless you set up IPsec between this computer and others yourself. VPN connections you start from here keep working.");
        }

        if (Program("TheFirewall"))
        {
            return new(PortAdviceLevel.CheckFirst, "TheFirewall's temporary access page.",
                "People outside your local network can't sign in there to open ports for themselves any more.");
        }

        if (Service("WinRM") || (tcp && port.Port is 5985 or 5986))
        {
            return new(PortAdviceLevel.CheckFirst, "WinRM: remote PowerShell, Server Manager and tools such as Ansible.",
                "Those tools can't manage this computer from outside any more. Remote Desktop isn't affected.");
        }

        // ---- Databases
        if (Program("sqlservr") || (tcp && port.Port == 1433))
        {
            return new(PortAdviceLevel.CheckFirst, "SQL Server database. Attackers try passwords here around the clock.",
                "Websites and programs on this computer keep working. Those on other computers outside your network can't use the database any more: if there are any, choose Manage and allow only their addresses.");
        }

        if (Service("SQLBrowser") || (!tcp && port.Port == 1434))
        {
            return new(PortAdviceLevel.CheckFirst, "SQL Server Browser: tells programs which port a named instance (SERVER\\NAME) uses.",
                "Programs outside your network that connect by instance name must use the port number instead.");
        }

        if (Program("mysqld", "mariadbd", "postgres", "oracle", "tnslsnr", "mongod", "redis-server", "memurai", "memcached") ||
            (tcp && port.Port is 3306 or 5432 or 1521 or 27017 or 6379 or 11211 or 9200))
        {
            return new(PortAdviceLevel.CheckFirst, $"{port.KnownName ?? port.ProcessName ?? "Database"}: a database, which should not be open to the whole internet.",
                "Programs on this computer keep working. Those on other computers outside your network can't use it any more: if there are any, choose Manage and allow only their addresses.");
        }

        // ---- Services for other people
        if (Service("NTDS", "Kdc", "ADWS") || (Program("lsass") && port.Port < FirstDynamicPort) || port.Port is 88 or 389 or 464 or 636 or 3268 or 3269 or 9389)
        {
            return new(PortAdviceLevel.CheckFirst, "Active Directory: how computers and people in your domain sign in.",
                "Only computers outside your local network are affected. It should never be open to the internet, but check first if other sites belong to this domain.");
        }

        if (Service("DNS") || (port.Port == 53 && !Service("SharedAccess")))
        {
            return new(PortAdviceLevel.CheckFirst, "DNS server: answers name lookups from others.",
                "This computer can still look up names itself. Keep it open only if this computer hosts the DNS of a public domain.");
        }

        if (tcp && (port.Port is 80 or 443 or 8080 or 8443 || Program("w3wp", "nginx", "httpd", "caddy", "tomcat")))
        {
            return new(PortAdviceLevel.CheckFirst, "Web server: the websites and web applications on this computer.",
                port.Port == 80
                    ? "Visitors from outside can't open them any more, and free certificates (Let's Encrypt) may stop renewing."
                    : "Visitors from outside can't open them any more. Remote Desktop Gateway and SSTP VPN also use port 443.");
        }

        if (tcp && port.Port is 25 or 465 or 587 or 110 or 995 or 143 or 993)
        {
            return new(PortAdviceLevel.CheckFirst, "Mail server.",
                port.Port == 25 ? "Other mail servers can't deliver mail to this computer any more." : "People outside your network can't send or read mail through this computer any more.");
        }

        if (Service("FTPSVC") || (tcp && port.Port is 20 or 21 or 990))
        {
            return new(PortAdviceLevel.CheckFirst, "FTP: file transfers.", "People and programs outside your network can't upload or download files over FTP any more.");
        }

        if (Service("SNMP") || (!tcp && port.Port is 161 or 162))
        {
            return new(PortAdviceLevel.CheckFirst, "SNMP: lets monitoring systems read this computer's state.",
                "A monitoring system outside your network can't check this computer any more.");
        }

        if (Program("vmms", "vmwp") || (tcp && port.Port is 2179 or 6600))
        {
            return new(PortAdviceLevel.CheckFirst, "Hyper-V: opening virtual machine screens and moving machines from another computer.",
                "The virtual machines keep running. Managing them from a computer outside your network stops working.");
        }

        // ---- Windows' own services, meant for the local network only
        if (port.Port is 445 or 137 or 138 or 139)
        {
            return new(PortAdviceLevel.SafeToClose, "Windows file and printer sharing. It should never be open to the internet.",
                "Shared folders keep working on your local network. Only computers elsewhere can't open them any more.");
        }

        if (tcp && port.Port is 135 or 593 || Service("RpcSs", "RpcEptMapper"))
        {
            return new(PortAdviceLevel.SafeToClose, "Windows RPC: used by administration consoles on other computers.",
                "Nothing changes on this computer. Consoles on your local network keep working.");
        }

        if (Service("SSDPSRV", "upnphost", "fdPHost", "FDResPub", "lltdsvc") || port.Port is 1900 or 2869 or 3702 or 5353 or 5355 or 5357 or 5358)
        {
            return new(PortAdviceLevel.SafeToClose, "Finds printers, computers and other devices on your local network.",
                "Nothing: it is only meant for the local network, which keeps working.");
        }

        if (Service("W32Time") || (!tcp && port.Port == 123))
        {
            return new(PortAdviceLevel.SafeToClose, "Windows Time: keeps the clock right.",
                "This computer's clock keeps synchronising. Only computers elsewhere that use this one as their time server are affected.");
        }

        if (Service("DoSvc") || port.Port == 7680)
        {
            return new(PortAdviceLevel.SafeToClose, "Delivery Optimization: shares downloaded Windows updates with other computers.",
                "Windows Update keeps working.");
        }

        if (Service("CDPSvc", "CDPUserSvc", "iphlpsvc", "SharedAccess", "WpnService", "DiagTrack") || (tcp && port.Port is 5040 or 47001) || (!tcp && port.Port is 5050 or 3544))
        {
            return new(PortAdviceLevel.SafeToClose, "A Windows component that listens by default.", "Nothing that is used from outside.");
        }

        if (port.Port >= FirstDynamicPort && IsWindowsProgram(port))
        {
            return new(PortAdviceLevel.SafeToClose, "A port Windows picked for its own remote administration (RPC). The number changes when Windows restarts.",
                "Nothing changes on this computer. Consoles on your local network keep working.");
        }

        // ---- Everything else
        var program = port.Services.FirstOrDefault() ?? port.ProcessName;
        return new(PortAdviceLevel.CheckFirst,
            program is null ? "TheFirewall doesn't know what this port is for." : $"Used by {program}. TheFirewall doesn't know whether something outside needs it.",
            "Programs and people outside your network can't connect to it any more. If something stops working, open it again here.");
    }

    /// <summary>Programs that are part of Windows and only open ports for remote administration.</summary>
    private static bool IsWindowsProgram(ListeningPort port) =>
        port.ProcessName is { } name &&
        name.ToUpperInvariant() is "SVCHOST" or "LSASS" or "WININIT" or "SERVICES" or "SPOOLSV" or "DFSRS" or "DNS" &&
        (port.ProcessPath is null || port.ProcessPath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase));
}
