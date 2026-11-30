using System.Globalization;
using TheFirewall.Core.Ports;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.Core.Security;

/// <summary>Turns <see cref="SecurityFacts"/> into a list of checks with a score, and the fixes for failed ones.</summary>
public static class SecurityChecklist
{
    public const int DefaultRdpPort = 3389;
    public const int RecommendedLockoutThreshold = 10;
    public const int RecommendedLockoutMinutes = 15;
    public const int RecommendedPasswordLength = 12;

    /// <summary>Services that should not be reachable from everywhere, by port.</summary>
    public static IReadOnlyList<(int Port, string Protocol, string Name)> RiskyServices { get; } =
    [
        (23, "TCP", "Telnet"),
        (135, "TCP", "Windows RPC"),
        (139, "TCP", "NetBIOS file sharing"),
        (445, "TCP", "File sharing (SMB)"),
        (1433, "TCP", "SQL Server"),
        (1434, "UDP", "SQL Server Browser"),
        (3306, "TCP", "MySQL / MariaDB"),
        (5432, "TCP", "PostgreSQL"),
        (5900, "TCP", "VNC"),
        (5985, "TCP", "Remote management (WinRM, HTTP)"),
        (5986, "TCP", "Remote management (WinRM, HTTPS)"),
        (6379, "TCP", "Redis"),
        (9200, "TCP", "Elasticsearch"),
        (27017, "TCP", "MongoDB"),
    ];

    /// <summary>Names the built-in Administrator account has out of the box (in common Windows languages).</summary>
    private static readonly HashSet<string> DefaultAdminNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Administrator", "Administrateur", "Administrador", "Administratör", "Administratore", "Administrators",
        "Järjestelmänvalvoja", "Rendszergazda", "Администратор", "Administratorius", "Administraator", "Správce", "Administrátor",
        "Yönetici", "Beheerder",
    };

    public static SecurityReport Evaluate(SecurityFacts facts, DateTimeOffset now)
    {
        var os = facts.Os;
        var checks = new List<SecurityCheck>
        {
            FirewallOn(facts.FirewallProfiles),
            FirewallInbound(facts.FirewallProfiles),
            Protection(facts.ProtectionEnabled),
            Audit(os),
            RdpNla(os),
            RdpExposed(facts),
            RdpPort(os),
        };
        checks.AddRange(ExposedServices(facts.ListeningPorts));
        checks.Add(Smb1(os));
        checks.Add(Lockout(os));
        checks.Add(PasswordLength(os));
        checks.Add(AdminName(os));
        checks.Add(Guest(os));

        foreach (var check in checks.Where(c => c.State != SecurityCheckState.Failed))
        {
            check.Fix = null;
        }

        return new SecurityReport
        {
            Checks = checks,
            Score = Score(checks),
            Issues = checks.Count(c => c.State == SecurityCheckState.Failed),
            CheckedUtc = now,
            Problems = [.. os.Problems],
        };
    }

    /// <summary>The share of passed checks, weighted by severity (High 3, Medium 2, Low 1); unknown ones don't count.</summary>
    public static int Score(IEnumerable<SecurityCheck> checks)
    {
        int passed = 0, total = 0;
        foreach (var check in checks.Where(c => c.State is SecurityCheckState.Passed or SecurityCheckState.Failed))
        {
            int weight = check.Severity switch
            {
                SecuritySeverity.High => 3,
                SecuritySeverity.Medium => 2,
                _ => 1,
            };
            total += weight;
            passed += check.State == SecurityCheckState.Passed ? weight : 0;
        }

        return total == 0 ? 100 : (int)Math.Round(100.0 * passed / total, MidpointRounding.AwayFromZero);
    }

    private static SecurityCheck Unknown(string id, string title, SecuritySeverity severity, string why) => new()
    {
        Id = id,
        Title = title,
        Severity = severity,
        State = SecurityCheckState.Unknown,
        Finding = "This could not be checked.",
        Advice = why,
    };

    private static string ProfileNames(IEnumerable<WfProfileStatus> profiles) =>
        string.Join(", ", profiles.Select(p => p.Profile.ToString()));

    private static SecurityCheck FirewallOn(List<WfProfileStatus>? profiles)
    {
        const string title = "Windows Firewall is on for every network type";
        const string why = "With Windows Firewall off, TheFirewall's bans and port rules have no effect, and every listening program can be reached.";
        if (profiles is null || profiles.Count == 0)
        {
            return Unknown("firewall-on", title, SecuritySeverity.High, why);
        }

        var off = profiles.Where(p => !p.Enabled).ToList();
        return new SecurityCheck
        {
            Id = "firewall-on",
            Title = title,
            Severity = SecuritySeverity.High,
            State = off.Count == 0 ? SecurityCheckState.Passed : SecurityCheckState.Failed,
            Finding = off.Count == 0 ? "On for Domain, Private and Public networks." : $"Off for: {ProfileNames(off)}.",
            Advice = why,
            Fix = new SecurityFix
            {
                Label = "Turn on",
                Description = $"Turns Windows Firewall on for {ProfileNames(off)} networks. A backup of the firewall configuration is saved first.",
            },
        };
    }

    private static SecurityCheck FirewallInbound(List<WfProfileStatus>? profiles)
    {
        const string title = "Incoming connections are blocked unless a rule allows them";
        const string why = "When unmatched incoming connections are allowed, every program that listens on a port can be reached from the network.";
        if (profiles is null || profiles.Count == 0)
        {
            return Unknown("firewall-inbound", title, SecuritySeverity.High, why);
        }

        var open = profiles.Where(p => !p.DefaultInboundBlock).ToList();
        return new SecurityCheck
        {
            Id = "firewall-inbound",
            Title = title,
            Severity = SecuritySeverity.High,
            State = open.Count == 0 ? SecurityCheckState.Passed : SecurityCheckState.Failed,
            Finding = open.Count == 0 ? "Blocked by default for every network type." : $"Allowed by default for: {ProfileNames(open)}.",
            Advice = why,
            Fix = new SecurityFix
            {
                Label = "Block by default",
                Description = $"Sets incoming connections to Block for {ProfileNames(open)} networks. Programs that have their own allow rule keep working. A backup is saved first.",
                Warning = "Programs that only worked because everything was allowed stop accepting connections from other computers until you add a rule for them.",
            },
        };
    }

    private static SecurityCheck Protection(bool enabled) => new()
    {
        Id = "protection",
        Title = "TheFirewall's protection is on",
        Severity = SecuritySeverity.High,
        State = enabled ? SecurityCheckState.Passed : SecurityCheckState.Failed,
        Finding = enabled ? "Attackers are banned after repeated failed logins." : "Protection is paused: failed logins are recorded but nobody is banned.",
        Advice = "While protection is paused, attackers can keep guessing passwords.",
        Fix = new SecurityFix { Label = "Resume", Description = "Resumes protection: addresses that fail to log in too often are banned again." },
    };

    private static SecurityCheck Audit(OsSecurityFacts os)
    {
        const string title = "Failed logons are recorded by Windows";
        const string why = "Without the audit policy \"Logon: Failure\", Windows doesn't log failed Remote Desktop and network logons, so TheFirewall can't see attacks on them.";
        if (os.LogonFailureAudited is not { } audited)
        {
            return Unknown("audit-logon", title, SecuritySeverity.Medium, why);
        }

        return new SecurityCheck
        {
            Id = "audit-logon",
            Title = title,
            Severity = SecuritySeverity.Medium,
            State = audited ? SecurityCheckState.Passed : SecurityCheckState.Failed,
            Finding = audited ? "Failed logons are written to the Security log (event 4625)." : "Failed logons are not written to the Security log.",
            Advice = why,
            Fix = new SecurityFix { Label = "Turn on", Description = "Turns on the audit policy \"Logon: Failure\". Group Policy may turn it off again on domain computers." },
        };
    }

    private static SecurityCheck NotApplicable(string id, string title, SecuritySeverity severity, string finding, string why) => new()
    {
        Id = id,
        Title = title,
        Severity = severity,
        State = SecurityCheckState.NotApplicable,
        Finding = finding,
        Advice = why,
    };

    private static SecurityCheck RdpNla(OsSecurityFacts os)
    {
        const string title = "Remote Desktop requires Network Level Authentication";
        const string why = "Without it, anyone can open a Windows sign-in screen on this server before proving who they are, which uses resources and exposes more of Windows to attacks.";
        if (os.RdpEnabled == false)
        {
            return NotApplicable("rdp-nla", title, SecuritySeverity.High, "Remote Desktop is turned off.", why);
        }

        if (os.RdpNlaRequired is not { } nla)
        {
            return Unknown("rdp-nla", title, SecuritySeverity.High, why);
        }

        return new SecurityCheck
        {
            Id = "rdp-nla",
            Title = title,
            Severity = SecuritySeverity.High,
            State = nla ? SecurityCheckState.Passed : SecurityCheckState.Failed,
            Finding = nla ? "People must sign in before a session starts." : "Anyone who reaches the port gets a Windows sign-in screen.",
            Advice = why,
            Fix = new SecurityFix
            {
                Label = "Require it",
                Description = "Requires Network Level Authentication for new Remote Desktop connections. Current sessions are not affected.",
                Warning = "Very old Remote Desktop programs (before Windows 7) can no longer connect.",
            },
        };
    }

    private static SecurityCheck RdpPort(OsSecurityFacts os)
    {
        const string title = "Remote Desktop doesn't use the default port";
        const string why = "Most automated attacks only try port 3389. Another port doesn't stop a determined attacker, but it removes a lot of noise.";
        if (os.RdpEnabled == false)
        {
            return NotApplicable("rdp-port", title, SecuritySeverity.Low, "Remote Desktop is turned off.", why);
        }

        if (os.RdpPort is not { } port)
        {
            return Unknown("rdp-port", title, SecuritySeverity.Low, why);
        }

        return new SecurityCheck
        {
            Id = "rdp-port",
            Title = title,
            Severity = SecuritySeverity.Low,
            State = port == DefaultRdpPort ? SecurityCheckState.Failed : SecurityCheckState.Passed,
            Finding = $"Remote Desktop listens on port {port.ToString(CultureInfo.InvariantCulture)}.",
            Advice = why,
            Fix = new SecurityFix
            {
                Label = "Change port",
                Description = "Moves Remote Desktop to the port you choose: TheFirewall allows the new port in Windows Firewall (with the same address limits " +
                              "as the current Remote Desktop rule), moves your Ports page settings to it, changes the port and restarts Remote Desktop.",
                Warning = "Everyone connected with Remote Desktop, including you, is disconnected right away. Reconnect with the computer name followed by " +
                          "a colon and the new port, for example SERVER01:50123. Routers or cloud firewalls in front of this server must allow the new port too, " +
                          "or nobody can connect from outside.",
                InputLabel = "New port for Remote Desktop (1025–65535)",
                InputDefault = "50123",
            },
        };
    }

    private static SecurityCheck RdpExposed(SecurityFacts facts)
    {
        const string title = "Remote Desktop can't be reached by everyone";
        const string why = "Remote Desktop open to the whole internet is the most attacked service on Windows servers. Limit it to known addresses, or keep it closed and open it for yourself with temporary access.";
        var os = facts.Os;
        if (os.RdpEnabled == false)
        {
            return NotApplicable("rdp-exposed", title, SecuritySeverity.High, "Remote Desktop is turned off.", why);
        }

        int port = os.RdpPort ?? DefaultRdpPort;
        var listening = facts.ListeningPorts.Where(p => p.Port == port).ToList();
        if (listening.Count == 0)
        {
            return Unknown("rdp-exposed", title, SecuritySeverity.High, why);
        }

        bool open = listening.Any(p => p.Exposure == PortExposure.Open);
        return new SecurityCheck
        {
            Id = "rdp-exposed",
            Title = title,
            Severity = SecuritySeverity.High,
            State = open ? SecurityCheckState.Failed : SecurityCheckState.Passed,
            Finding = open
                ? $"Port {port.ToString(CultureInfo.InvariantCulture)} is open to every address."
                : listening[0].ExposureText is { Length: > 0 } text ? text : "Only some addresses can connect.",
            Advice = why,
            Fix = facts.TemporaryAccessReady
                ? new SecurityFix
                {
                    Label = "Close it",
                    Description = $"Closes port {port.ToString(CultureInfo.InvariantCulture)} on the Ports page and allows temporary access to it: your whitelist and " +
                                  "local network can still connect, and the people on the Temporary access page can open it for themselves with their code.",
                    Warning = "People who connect from other addresses can't start new connections until they open it from the temporary access page. " +
                              "Make sure you can sign in there yourself before you continue.",
                }
                : new SecurityFix
                {
                    Label = "Set up temporary access",
                    Description = "Set up temporary access first, so you can still get in after Remote Desktop is closed. Then come back here to close it.",
                    OpensPage = "temporary-access",
                },
        };
    }

    private static IEnumerable<SecurityCheck> ExposedServices(List<ListeningPort> listening)
    {
        var exposed = RiskyServices
            .Where(s => listening.Any(p => p.Port == s.Port && p.Protocol == s.Protocol && p.Exposure == PortExposure.Open))
            .ToList();
        if (exposed.Count == 0)
        {
            yield return new SecurityCheck
            {
                Id = "exposed-services",
                Title = "Sensitive services aren't open to everyone",
                Severity = SecuritySeverity.High,
                State = listening.Count == 0 ? SecurityCheckState.Unknown : SecurityCheckState.Passed,
                Finding = listening.Count == 0
                    ? "The listening ports could not be read."
                    : "No file sharing, database, remote management or similar service can be reached from every address.",
                Advice = "Services such as file sharing, databases and remote management are frequent targets and are rarely meant to be reachable from the internet.",
            };
            yield break;
        }

        foreach (var (port, protocol, name) in exposed)
        {
            var p = port.ToString(CultureInfo.InvariantCulture);
            yield return new SecurityCheck
            {
                Id = $"exposed-{p}",
                Title = $"{name} isn't open to everyone",
                Severity = SecuritySeverity.High,
                State = SecurityCheckState.Failed,
                Finding = $"Port {p} ({protocol}) can be reached from every address.",
                Advice = $"{name} is a frequent target and is rarely meant to be reachable from the internet.",
                Fix = new SecurityFix
                {
                    Label = "Close it",
                    Description = $"Closes port {p} ({protocol}) on the Ports page. Your local network and whitelist can still connect; you can open it again there any time.",
                    Warning = "Computers outside your local network and whitelist can no longer connect to it.",
                },
            };
        }
    }

    private static SecurityCheck Smb1(OsSecurityFacts os)
    {
        const string title = "The outdated SMB1 file sharing protocol is off";
        const string why = "SMB1 is decades old and was used by WannaCry and other worms. Nothing current needs it.";
        if (os.Smb1Enabled is not { } on)
        {
            return Unknown("smb1", title, SecuritySeverity.High, why);
        }

        return new SecurityCheck
        {
            Id = "smb1",
            Title = title,
            Severity = SecuritySeverity.High,
            State = on ? SecurityCheckState.Failed : SecurityCheckState.Passed,
            Finding = on ? "SMB1 is turned on for file sharing." : "SMB1 is off.",
            Advice = why,
            Fix = new SecurityFix
            {
                Label = "Turn off",
                Description = "Turns off SMB1 for this computer's file sharing. SMB2 and SMB3 keep working.",
                Warning = "Very old devices that can only use SMB1 (for example Windows XP or old scanners and NAS boxes) can no longer reach this computer's shares.",
            },
        };
    }

    private static SecurityCheck Lockout(OsSecurityFacts os)
    {
        const string title = "Accounts are locked after repeated wrong passwords";
        const string why = "TheFirewall bans attacking addresses, but an attacker using many addresses could still try many passwords. Locking the account for a while stops that.";
        if (os.IsDomainController)
        {
            return NotApplicable("lockout", title, SecuritySeverity.Medium, "On a domain controller this is set by the domain's Group Policy.", why);
        }

        if (os.LockoutThreshold is not { } threshold)
        {
            return Unknown("lockout", title, SecuritySeverity.Medium, why);
        }

        bool ok = threshold is > 0 and <= 50;
        return new SecurityCheck
        {
            Id = "lockout",
            Title = title,
            Severity = SecuritySeverity.Medium,
            State = ok ? SecurityCheckState.Passed : SecurityCheckState.Failed,
            Finding = threshold == 0
                ? "Accounts are never locked."
                : $"Accounts are locked after {threshold.ToString(CultureInfo.InvariantCulture)} wrong passwords" +
                  (os.LockoutDurationMinutes is { } minutes ? $" for {minutes.ToString(CultureInfo.InvariantCulture)} minutes." : "."),
            Advice = why,
            Fix = new SecurityFix
            {
                Label = "Turn on",
                Description = $"Locks an account for {RecommendedLockoutMinutes} minutes after {RecommendedLockoutThreshold} wrong passwords within {RecommendedLockoutMinutes} minutes.",
                Warning = "Someone who keeps trying a wrong password can lock a real user out for a while. The built-in Administrator account is " +
                          "usually exempt when you sign in at the console.",
            },
        };
    }

    private static SecurityCheck PasswordLength(OsSecurityFacts os)
    {
        const string title = "Passwords must be at least 12 characters";
        const string why = "Short passwords are guessed quickly. Longer ones are the best protection against brute-force attacks.";
        if (os.IsDomainController)
        {
            return NotApplicable("password-length", title, SecuritySeverity.Medium, "On a domain controller this is set by the domain's Group Policy.", why);
        }

        if (os.MinPasswordLength is not { } length)
        {
            return Unknown("password-length", title, SecuritySeverity.Medium, why);
        }

        return new SecurityCheck
        {
            Id = "password-length",
            Title = title,
            Severity = SecuritySeverity.Medium,
            State = length >= RecommendedPasswordLength ? SecurityCheckState.Passed : SecurityCheckState.Failed,
            Finding = length == 0 ? "Any password length is accepted, even an empty one." : $"Passwords need at least {length.ToString(CultureInfo.InvariantCulture)} characters.",
            Advice = why,
            Fix = new SecurityFix
            {
                Label = "Require 12",
                Description = $"Requires at least {RecommendedPasswordLength} characters for new passwords on this computer's accounts. Existing passwords keep working until they are changed.",
            },
        };
    }

    private static SecurityCheck AdminName(OsSecurityFacts os)
    {
        const string title = "The built-in Administrator account isn't using its well-known name";
        const string why = "Attackers try \"Administrator\" first because every Windows computer has it. With another name (or the account turned off) they have to guess the user name too.";
        if (os.IsDomainController)
        {
            return NotApplicable("admin-name", title, SecuritySeverity.Medium, "On a domain controller this is the domain's Administrator account; rename it with Active Directory tools.", why);
        }

        if (os.AdminName is not { } name || os.AdminEnabled is not { } enabled)
        {
            return Unknown("admin-name", title, SecuritySeverity.Medium, why);
        }

        bool wellKnown = DefaultAdminNames.Contains(name);
        return new SecurityCheck
        {
            Id = "admin-name",
            Title = title,
            Severity = SecuritySeverity.Medium,
            State = wellKnown && enabled ? SecurityCheckState.Failed : SecurityCheckState.Passed,
            Finding = !enabled ? $"The account \"{name}\" is turned off." : wellKnown ? $"The account is called \"{name}\" and is turned on." : $"The account is called \"{name}\".",
            Advice = why,
            Fix = new SecurityFix
            {
                Label = "Rename",
                Description = $"Renames the account \"{name}\". Its password, files and group memberships stay the same.",
                Warning = $"From now on you sign in with the new name instead of \"{name}\" (also with Remote Desktop and saved connections). " +
                          "Scripts, scheduled tasks or services that use the old name must be updated. Write the new name down before you continue.",
                InputLabel = "New name for the account (up to 20 letters, digits, - or _)",
                InputDefault = string.Empty,
            },
        };
    }

    private static SecurityCheck Guest(OsSecurityFacts os)
    {
        const string title = "The Guest account is turned off";
        const string why = "The Guest account lets anyone sign in without a password on some systems. It is off by default and should stay off.";
        if (os.IsDomainController)
        {
            return NotApplicable("guest", title, SecuritySeverity.Medium, "On a domain controller this is the domain's Guest account; manage it with Active Directory tools.", why);
        }

        if (os.GuestEnabled is not { } enabled)
        {
            return Unknown("guest", title, SecuritySeverity.Medium, why);
        }

        return new SecurityCheck
        {
            Id = "guest",
            Title = title,
            Severity = SecuritySeverity.Medium,
            State = enabled ? SecurityCheckState.Failed : SecurityCheckState.Passed,
            Finding = enabled ? "The Guest account is turned on." : "The Guest account is off.",
            Advice = why,
            Fix = new SecurityFix { Label = "Turn off", Description = "Turns the Guest account off." },
        };
    }

    /// <summary>Checks a new name for the Administrator account; returns why it can't be used, or null.</summary>
    public static string? CheckAccountName(string? name)
    {
        var trimmed = (name ?? string.Empty).Trim();
        if (trimmed.Length is 0 or > 20)
        {
            return "Enter a name of 1 to 20 characters.";
        }

        if (trimmed.Any(c => !(char.IsLetterOrDigit(c) || c is '-' or '_' or '.')) || trimmed.EndsWith('.'))
        {
            return "Use only letters, digits, -, _ and . (not at the end).";
        }

        if (DefaultAdminNames.Contains(trimmed))
        {
            return "Choose a name attackers won't guess, not another well-known one.";
        }

        return null;
    }

    /// <summary>Checks a new Remote Desktop port; returns why it can't be used, or null.</summary>
    public static string? CheckRdpPort(string? text, int currentPort, IEnumerable<ListeningPort> listening, int? accessPagePort)
    {
        if (!int.TryParse((text ?? string.Empty).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1025 or > 65535)
        {
            return "Enter a port from 1025 to 65535.";
        }

        if (port == currentPort)
        {
            return $"Remote Desktop already uses port {port.ToString(CultureInfo.InvariantCulture)}.";
        }

        if (port == accessPagePort)
        {
            return "That port is used by the temporary access page.";
        }

        // Remote Desktop itself may still listen on the port it is moving back to.
        if (listening.FirstOrDefault(p => p.Port == port && p.Protocol == "TCP" &&
                                          !p.ServiceNames.Contains("TermService", StringComparer.OrdinalIgnoreCase)) is { } used)
        {
            return $"Port {port.ToString(CultureInfo.InvariantCulture)} is already used by {used.ProcessName ?? "another program"}.";
        }

        return null;
    }
}
